/*

Copyright (C) 2017 Sergej Schumilo

This file is part of QEMU-PT (Nyx).

QEMU-PT is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 2 of the License, or
(at your option) any later version.

QEMU-PT is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with QEMU-PT.  If not, see <http://www.gnu.org/licenses/>.

*/

#include "qemu/osdep.h"

#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

#include "chardev/char-fe.h"
#include "exec/ram_addr.h"
#include "hw/hw.h"
#include "hw/i386/pc.h"
#include "hw/pci/msi.h"
#include "hw/pci/msix.h"
#include "hw/pci/pci.h"
#include "hw/qdev-properties.h"
#include "migration/migration.h"
#include "qapi/error.h"
#include "qapi/visitor.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qemu/event_notifier.h"
#include "qom/object_interfaces.h"
#include "sysemu/hostmem.h"
#include "sysemu/kvm.h"
#include "sysemu/qtest.h"
#include "nyx/debug.h"
#include "nyx/helpers.h"
#include "nyx/hypercall/hypercall.h"
#include "nyx/interface.h"
#include "nyx/memory_access.h"
#include "nyx/sharedir.h"
#include "nyx/snapshot/devices/state_reallocation.h"
#include "nyx/state/state.h"
#include "nyx/synchronization.h"
#include "nyx/trace_dump.h"
#include "nyx/pt.h"
#include "nyx/pt_backend.h"
#include "nyx/redqueen.h"
#include "nyx/auxiliary_buffer.h"

#define CONVERT_UINT64(x) (uint64_t)(strtoull(x, NULL, 16))

#define TYPE_NYX_MEM "nyx"
#define NYX_MEM(obj) OBJECT_CHECK(nyx_interface_state, (obj), TYPE_NYX_MEM)

static void nyx_realize(DeviceState *dev, Error **errp);

typedef struct nyx_interface_state {
    DeviceState parent_obj;

    Chardev    *nyx_chr_drv_state;
    CharBackend chr;

    char *sharedir;

    char    *workdir;
    uint32_t worker_id;
    uint64_t cow_primary_size;

    char *redqueen_workdir;
    char *data_bar_fd_0;
    char *data_bar_fd_1;
    char *data_bar_fd_2;
    char *bitmap_file;

    char *filter_bitmap[4];
    char *ip_filter[4][2];

    uint32_t bitmap_size;
    uint32_t input_buffer_size;

    bool dump_pt_trace;
    bool edge_cb_trace;

    bool redqueen;

    uint32_t aux_buffer_size;

    /* "vmx", "perf" or "none"; unset: vmx with the Nyx KVM module, else perf
     * if the host has the intel_pt PMU. See nyx/pt_backend.h */
    char *pt_backend;

    /* "hw" or "sw" (perf backend only); unset: hw if the kernel can program
     * the CR3 filter, else sw. See nyx/pt_backend.h */
    char *pt_cr3_filter_mode;
} nyx_interface_state;

static void nyx_interface_event(void *opaque, int event)
{
}

static void send_char(char val, void *tmp_s)
{
    nyx_interface_state *s = tmp_s;

    assert(val == NYX_INTERFACE_PING);
    __sync_synchronize();

    qemu_chr_fe_write(&s->chr, (const uint8_t *)&val, 1);
}

static int nyx_interface_can_receive(void *opaque)
{
    return sizeof(int64_t);
}

static nyx_interface_state *state = NULL;

static void init_send_char(nyx_interface_state *s)
{
    state = s;
}

bool interface_send_char(char val)
{
    if (state) {
        send_char(val, state);
        return true;
    }
    return false;
}

static void nyx_interface_receive(void *opaque, const uint8_t *buf, int size)
{
    int i;
    for (i = 0; i < size; i++) {
        switch (buf[i]) {
        case NYX_INTERFACE_PING:
            synchronization_unlock();
            break;
        case '\n':
            break;
        case 'E':
            exit(0);
        default:
            break;
            assert(false);
        }
    }
}

static int nyx_create_payload_buffer(nyx_interface_state *s,
                                     uint64_t             buffer_size,
                                     const char          *file,
                                     Error              **errp)
{
    void       *ptr;
    int         fd;
    struct stat st;

    fd = open(file, O_CREAT | O_RDWR, S_IRWXU | S_IRWXG | S_IRWXO);
    assert(ftruncate(fd, buffer_size) == 0);
    stat(file, &st);
    nyx_debug_p(INTERFACE_PREFIX, "new shm file: (max size: %lx) %lx\n", buffer_size,
                st.st_size);

    assert(buffer_size == st.st_size);
    ptr = mmap(0, buffer_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);

    if (ptr == MAP_FAILED) {
        error_setg_errno(errp, errno, "Failed to mmap memory");
        return -1;
    }

    GET_GLOBAL_STATE()->shared_payload_buffer_fd   = fd;
    GET_GLOBAL_STATE()->shared_payload_buffer_size = buffer_size;

    init_send_char(s);

    return 0;
}

static void nyx_guest_setup_bitmap(nyx_interface_state *s,
                                   char                *filename,
                                   uint32_t             bitmap_size)
{
    void       *ptr;
    int         fd;
    struct stat st;

    fd = open(filename, O_CREAT | O_RDWR, S_IRWXU | S_IRWXG | S_IRWXO);
    assert(ftruncate(fd, bitmap_size) == 0);
    stat(filename, &st);
    assert(bitmap_size == st.st_size);
    ptr = mmap(0, bitmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    GET_GLOBAL_STATE()->shared_bitmap_ptr       = (void *)ptr;
    GET_GLOBAL_STATE()->shared_bitmap_fd        = fd;
    GET_GLOBAL_STATE()->shared_bitmap_size      = bitmap_size;
    GET_GLOBAL_STATE()->shared_bitmap_real_size = bitmap_size;
}


static void nyx_guest_setup_ijon_buffer(nyx_interface_state *s, char *filename)
{
    void       *ptr;
    int         fd;
    struct stat st;

    fd = open(filename, O_CREAT | O_RDWR, S_IRWXU | S_IRWXG | S_IRWXO);
    assert(ftruncate(fd, DEFAULT_NYX_IJON_BITMAP_SIZE) == 0);
    stat(filename, &st);
    assert(DEFAULT_NYX_IJON_BITMAP_SIZE == st.st_size);
    ptr = mmap(0, DEFAULT_NYX_IJON_BITMAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
               fd, 0);

    GET_GLOBAL_STATE()->shared_ijon_bitmap_ptr  = (void *)ptr;
    GET_GLOBAL_STATE()->shared_ijon_bitmap_fd   = fd;
    GET_GLOBAL_STATE()->shared_ijon_bitmap_size = DEFAULT_NYX_IJON_BITMAP_SIZE;
}

static bool verify_workdir_state(nyx_interface_state *s, Error **errp)
{
    char    *workdir = s->workdir;
    uint32_t id      = s->worker_id;
    char    *tmp;

    if (!folder_exits(workdir)) {
        nyx_error("Folder %s does not exist...\n", workdir);
        return false;
    }

    set_workdir_path(workdir);

    assert(asprintf(&tmp, "%s/dump/", workdir) != -1);
    if (!folder_exits(tmp)) {
        mkdir(tmp, S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH);
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/interface_%d", workdir, id) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...\n", tmp);
        free(tmp);
        return false;
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/payload_%d", workdir, id) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...\n", tmp);
        free(tmp);
        return false;
    } else {
        nyx_create_payload_buffer(s, s->input_buffer_size, tmp, errp);
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/bitmap_%d", workdir, id) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...\n", tmp);
        free(tmp);
        return false;
    } else {
        nyx_guest_setup_bitmap(s, tmp, s->bitmap_size);
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/ijon_%d", workdir, id) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...\n", tmp);
        free(tmp);
        return false;
    } else {
        nyx_guest_setup_ijon_buffer(s, tmp);
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/page_cache.lock", workdir) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...", tmp);
        free(tmp);
        return false;
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/page_cache.addr", workdir) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...\n", tmp);
        free(tmp);
        return false;
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/page_cache.dump", workdir) != -1);
    if (!file_exits(tmp)) {
        nyx_error("File %s does not exist...\n", tmp);
        free(tmp);
        return false;
    }
    free(tmp);

    assert(asprintf(&tmp, "%s/page_cache", workdir) != -1);
    init_page_cache(tmp);

    assert(asprintf(&tmp, "%s/redqueen_workdir_%d/", workdir, id) != -1);
    if (!folder_exits(tmp)) {
        nyx_error("Folder %s does not exist...\n", tmp);
        free(tmp);
        return false;
    } else {
        setup_redqueen_workdir(tmp);
    }
    free(tmp);

    init_redqueen_state();

    if (s->dump_pt_trace) {
        assert(asprintf(&tmp, "%s/pt_trace_dump_%d", workdir, id) != -1);
        pt_trace_dump_init(tmp);
        free(tmp);
    }

    if (s->edge_cb_trace) {
        redqueen_trace_init();
    }


    assert(asprintf(&tmp, "%s/aux_buffer_%d", workdir, id) != -1);
    init_aux_buffer(tmp);
    free(tmp);


    return true;
}

#define KVM_VMX_PT_GET_ADDRN _IO(KVMIO, 0xe9)

static void check_ipt_range(uint8_t i)
{
    int ret = 0;
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    ret     = ioctl(kvm, KVM_VMX_PT_GET_ADDRN, NULL);

    if (ret == -1) {
        nyx_abort("Multi range tracing is not supported!\n");
    }

    if (ret < (i + 1)) {
        nyx_abort("CPU supports only %d IP filters!\n", ret);
    }
    close(kvm);
}

static void check_available_ipt_ranges(nyx_interface_state *s)
{
    uint64_t addr_a, addr_b;

    /*
    Populating pt_ip_filter_configured/a/b[] from the -ip0.._ip3 device
    properties is NOT specific to vmx_pt: pt_perf.c's own hardware
    SET_FILTER programming and libxdc's software filter both read that same
    global state. Only the block below this comment answers a
    vmx_pt-specific question (does the Nyx KVM module expose
    KVM_CAP_NYX_PT / how many hardware range registers does it have), so
    only that part may be skipped for the perf backend. An earlier version
    of this function returned before ever reaching pt_setup_ip_filters(),
    which silently dropped all host-configured IP filters under
    pt_backend=perf (measured: --ip0 had zero effect on trace size).
    */
    for (uint8_t i = 0; i < INTEL_PT_MAX_RANGES; i++) {
        if (s->ip_filter[i][0] && s->ip_filter[i][1]) {
            addr_a = CONVERT_UINT64(s->ip_filter[i][0]);
            addr_b = CONVERT_UINT64(s->ip_filter[i][1]);
            if (addr_a < addr_b) {
                pt_setup_ip_filters(i, addr_a, addr_b);
            }
        }
    }

    /*
    KVM_CAP_NYX_PT gates the IP filter registers the Nyx KVM module exposes
    for vmx_pt (KVM_VMX_PT_SETUP_FILTER and friends). The perf backend
    configures its own address filters directly via
    perf_configure_addr()/perf_enable_addr() in pt_perf.c
    (PERF_ATTR_SIZE_VER5's addr_filters, no Nyx module involved), so this
    probe is answering a question the perf backend does not ask. Without
    this guard, requesting pt_backend=perf on a kernel with no Nyx module
    would abort here even though the CPU model check just above already
    correctly downgraded to the backdoor path.
    */
    if (pt_backend_kind == PT_BACKEND_PERF) {
        return;
    }

    int kvm_fd = qemu_open("/dev/kvm", O_RDWR);
    if (kvm_fd == -1) {
        nyx_abort("Could not access KVM kernel module (/dev/kvm)!\n");
    }

    if (ioctl(kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_NYX_PT) == 1) {
        for (uint8_t i = 1; i < INTEL_PT_MAX_RANGES; i++) {
            if (s->ip_filter[i][0] && s->ip_filter[i][1]) {
                check_ipt_range(i);
            }
        }
    }
    else{
        nyx_abort("KVM-Nyx support is missing...\n");
    }
    close(kvm_fd);
}

static bool verify_sharedir_state(nyx_interface_state *s, Error **errp)
{
    char *sharedir = s->sharedir;

    if (!folder_exits(sharedir)) {
        return false;
    }
    return true;
}


static void nyx_realize(DeviceState *dev, Error **errp)
{
    nyx_interface_state *s = NYX_MEM(dev);
    pt_backend_kind_t    pt_kind = PT_BACKEND_NONE;
    pt_cr3_filter_mode_t cr3_filter_kind = PT_CR3_FILTER_HW;

    /*
    Parse pt_backend first, before the workdir and sharedir checks below.
    Those abort on a missing directory, so validating the backend name after
    them meant a typo was only reported once a fully populated workdir
    already existed. This is pure validation; the actual selection happens
    further down, once kvm_init()'s capability probe result can be consulted.
    */
    if (s->pt_backend && !pt_backend_kind_from_string(s->pt_backend, &pt_kind)) {
        nyx_abort("Invalid pt_backend \"%s\" (expected vmx, perf or none)\n",
                  s->pt_backend);
    }

    if (s->pt_cr3_filter_mode &&
        !pt_cr3_filter_mode_from_string(s->pt_cr3_filter_mode, &cr3_filter_kind)) {
        nyx_abort("Invalid pt_cr3_filter_mode \"%s\" (expected hw or sw)\n",
                  s->pt_cr3_filter_mode);
    }

    if (s->bitmap_size <= 0) {
        s->bitmap_size = DEFAULT_NYX_BITMAP_SIZE;
    }

    if (s->aux_buffer_size < 0x1000 || (s->aux_buffer_size & 0xFFF) != 0) {
        fprintf(stderr, "Invalid aux buffer size (%d)...\n", s->aux_buffer_size);
        exit(1);
    }
    set_aux_buffer_size(s->aux_buffer_size);

    if (s->worker_id == 0xFFFF) {
        nyx_abort("Invalid worker id...\n");
    }

    if (s->cow_primary_size) {
        set_global_cow_cache_primary_size(s->cow_primary_size);
    }
    GET_GLOBAL_STATE()->worker_id = s->worker_id;

    if (!s->workdir || !verify_workdir_state(s, errp)) {
        nyx_abort("Invalid work dir...\n");
    }

    if (!s->sharedir || !verify_sharedir_state(s, errp)) {
        nyx_warn("Invalid sharedir...\n");
    } else {
        sharedir_set_dir(GET_GLOBAL_STATE()->sharedir, s->sharedir);
    }

    if (&s->chr) {
        qemu_chr_fe_set_handlers(&s->chr, nyx_interface_can_receive,
                                 nyx_interface_receive, nyx_interface_event, NULL, s,
                                 NULL, true);
    }

    /*
    Backend selection. Without an explicit pt_backend, keep what kvm_init()'s
    capability probe chose (vmx with the Nyx KVM module), except that a host
    without the module but with the intel_pt PMU traces through perf instead
    of running without PT.
    */
    if (!s->pt_backend) {
        pt_kind = pt_backend_kind;
        if (pt_kind == PT_BACKEND_NONE && perf_pt_available()) {
            pt_kind = PT_BACKEND_PERF;
        }
    }
    {
        pt_backend_kind_t kind = pt_kind;

        if (kind == PT_BACKEND_PERF && pt_backend_kind == PT_BACKEND_NONE) {
            /*
            kvm_init() ran before this device was realized and, seeing no Nyx
            KVM module, made two decisions at once: hypercalls move to the
            VMware I/O backdoor (nyx_no_pt_mode, left alone, still correct),
            and there is no Intel PT (nyx_pt / pt_trace_mode forced false,
            which is wrong here). Those were bundled because on this code's
            only prior stock-kernel path, no Nyx module really did mean no PT
            at all. The perf backend breaks that bundling: it drives
            perf_event_open() directly and was never conditioned on the Nyx
            KVM module (see pt_backend_perf in pt_perf.c, which touches no
            KVM_VMX_PT ioctl), so it works whether or not that module is
            present. Un-force the two flags kvm_init() got wrong for this one
            combination; nyx_no_pt_mode itself is untouched, since the
            backdoor hypercall trap in kvm_cpu_exec() asserts exactly that
            flag and nothing about which PT backend is running underneath it.
            */
            GET_GLOBAL_STATE()->nyx_pt        = true;
            GET_GLOBAL_STATE()->pt_trace_mode = true;
            nyx_debug("pt_backend=perf on a stock kernel: hypercalls via the "
                      "VMware I/O backdoor, tracing via perf_event_open()\n");
        }

        pt_backend_select(kind);
        fprintf(stderr, "[QEMU-Nyx] PT backend: %s\n", pt_backend_kind_to_string(kind));
    }

    /*
    Without an explicit pt_cr3_filter_mode, filter in hardware when the kernel
    can program IA32_RTIT_CR3_MATCH through perf and in libxdc otherwise.
    Asking for hw on a kernel that cannot do it fails here rather than at the
    first SUBMIT_CR3, well into a campaign.
    */
    if (pt_backend_kind == PT_BACKEND_PERF) {
        if (!s->pt_cr3_filter_mode) {
            cr3_filter_kind = perf_pt_cr3_hw_available() ? PT_CR3_FILTER_HW :
                                                           PT_CR3_FILTER_SW;
        } else if (cr3_filter_kind == PT_CR3_FILTER_HW &&
                   !perf_pt_cr3_hw_available()) {
            nyx_abort("pt_cr3_filter_mode=hw: this kernel does not accept the "
                      "perf cr3_filter bit (IA32_RTIT_CR3_MATCH write path "
                      "patch missing). Use pt_cr3_filter_mode=sw.\n");
        }
    }

    /*
    Software CR3 filtering only means anything against the perf backend's
    host wide trace stream: it needs the PIP packets and the unfiltered CR3
    range that only that backend produces. vmx_pt's hardware trace already
    excludes everything but the guest and emits no PIP to key on, so pairing
    sw filtering with it would silently suppress all coverage rather than do
    anything useful. Checked after backend selection above, so this sees the
    backend that will actually run.
    */
    if (cr3_filter_kind == PT_CR3_FILTER_SW && pt_backend_kind != PT_BACKEND_PERF) {
        nyx_abort("pt_cr3_filter_mode=sw requires pt_backend=perf\n");
    }
    pt_cr3_filter_mode = cr3_filter_kind;
    fprintf(stderr, "[QEMU-Nyx] PT CR3 filter mode: %s\n",
            pt_cr3_filter_mode_to_string(cr3_filter_kind));

    check_available_ipt_ranges(s);

    pt_setup_enable_hypercalls();
    init_crash_handler();
}

static Property nyx_interface_properties[] = {
    DEFINE_PROP_CHR("chardev", nyx_interface_state, chr),

    DEFINE_PROP_STRING("sharedir", nyx_interface_state, sharedir),
    DEFINE_PROP_STRING("workdir", nyx_interface_state, workdir),
    DEFINE_PROP_UINT32("worker_id", nyx_interface_state, worker_id, 0xFFFF),
    DEFINE_PROP_UINT64("cow_primary_size", nyx_interface_state, cow_primary_size, 0),
    /*
     * Since DEFINE_PROP_UINT64 is somehow broken (signed/unsigned madness),
     * let's use DEFINE_PROP_STRING and post-process all values by strtol...
     */
    DEFINE_PROP_STRING("ip0_a", nyx_interface_state, ip_filter[0][0]),
    DEFINE_PROP_STRING("ip0_b", nyx_interface_state, ip_filter[0][1]),
    DEFINE_PROP_STRING("ip1_a", nyx_interface_state, ip_filter[1][0]),
    DEFINE_PROP_STRING("ip1_b", nyx_interface_state, ip_filter[1][1]),
    DEFINE_PROP_STRING("ip2_a", nyx_interface_state, ip_filter[2][0]),
    DEFINE_PROP_STRING("ip2_b", nyx_interface_state, ip_filter[2][1]),
    DEFINE_PROP_STRING("ip3_a", nyx_interface_state, ip_filter[3][0]),
    DEFINE_PROP_STRING("ip3_b", nyx_interface_state, ip_filter[3][1]),


    DEFINE_PROP_UINT32("bitmap_size",
                       nyx_interface_state,
                       bitmap_size,
                       DEFAULT_NYX_BITMAP_SIZE),
    DEFINE_PROP_UINT32("input_buffer_size",
                       nyx_interface_state,
                       input_buffer_size,
                       DEFAULT_NYX_BITMAP_SIZE),
    DEFINE_PROP_BOOL("dump_pt_trace", nyx_interface_state, dump_pt_trace, false),
    DEFINE_PROP_BOOL("edge_cb_trace", nyx_interface_state, edge_cb_trace, false),
    DEFINE_PROP_UINT32("aux_buffer_size",
                       nyx_interface_state,
                       aux_buffer_size,
                       DEFAULT_AUX_BUFFER_SIZE),
    DEFINE_PROP_STRING("pt_backend", nyx_interface_state, pt_backend),
    DEFINE_PROP_STRING("pt_cr3_filter_mode", nyx_interface_state, pt_cr3_filter_mode),


    DEFINE_PROP_END_OF_LIST(),
};

static void nyx_interface_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    dc->realize     = nyx_realize;
    dc->props       = nyx_interface_properties;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
    dc->desc = "Nyx Interface";
}

static void nyx_interface_init(Object *obj)
{
}

static const TypeInfo nyx_interface_info = {
    .name          = TYPE_NYX_MEM,
    .parent        = TYPE_DEVICE,
    .instance_size = sizeof(nyx_interface_state),
    .instance_init = nyx_interface_init,
    .class_init    = nyx_interface_class_init,
};

static void nyx_interface_register_types(void)
{
    type_register_static(&nyx_interface_info);
}

type_init(nyx_interface_register_types)
