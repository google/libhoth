protocol_srcs = [
    'opentitan_version.c',
    'opentitan_boot_svc.c',
    'host_cmd.c',
    'rot_firmware_version.c',
    'payload_status.c',
    'panic.c',
    'payload_update.c',
    'statistics.c',
    'reboot.c',
    'chipinfo.c',
    'i2c.c',
    'authz_record.c',
    'progress.c',
    'spi_proxy.c',
    'payload_info.c',
    'controlled_storage.c',
    'jtag.c',
    'mauv.c',
    'hello.c',
    'key_rotation.c',
    'secure_boot.c',
    'command_version.c',
    'dfu_hostcmd.c',
    'dfu_check.c',
    'firmware_update.c',
    'flash_uid.c',
    'util.c',
    'console.c',
    'provisioning.c',
    'gpio_drive_strength.c',
    'update_session.c',
    'status.c',
    'target_watchdog.c',
]

incdir = libhoth_include_dirs

protocol_deps = []
protocol_copts = []
if libusb.found()
    protocol_deps += libusb
    protocol_copts += '-DLIBHOTH_SUPPORT_LIBUSB'
endif

libhoth_protocol = static_library(
    'hoth_protocols',
    protocol_srcs,
    include_directories: libhoth_include_dirs,
    dependencies: protocol_deps,
    c_args: protocol_copts,
    link_with: [libhoth_transport],
)
libhoth_objs += [libhoth_protocol.extract_all_objects(recursive: false)]

libhoth_protocol_headers = []
foreach s : protocol_srcs
    base_name = s.split('/')[-1]
    header_name = base_name.replace('.c', '.h')
    libhoth_protocol_headers += header_name
endforeach

install_headers(libhoth_protocol_headers, subdir: 'libhoth/protocol')
header_subdirs += 'libhoth/protocol'
