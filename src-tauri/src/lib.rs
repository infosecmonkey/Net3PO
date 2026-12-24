mod app_update;
mod projects;
mod quit;
mod report;
mod store;
mod tools;

use app_update::update_kind;
use projects::commands::{
    ProjectsLock, project_add, project_checklist_delete, project_checklist_save, project_create,
    project_delete, project_export, project_get, project_list, project_note_delete,
    project_note_save, project_redact_preview, project_update,
};
use report::commands::{report_export, report_redact_preview, report_save_image};
use store::commands::{StoreLock, store_load, store_save};
use tools::call_analyzer::commands::{
    CallRegistry, call_cancel, call_close, call_detail, call_message, call_open, call_save_audio,
};
use tools::cert_convert::commands::{cert_export, cert_inspect, cert_read_file};
use tools::cert_watch::commands::{
    cert_watch_cancel, cert_watch_csv, cert_watch_run, cert_watch_save_text,
};
use tools::cidr_planner::commands::{cidr_export, cidr_plan, cidr_save_text};
use tools::config_diff::commands::{diff_compare, diff_read_file, diff_save};
use tools::config_templates::commands::{
    templates_existing, templates_read_file, templates_render, templates_save_text, templates_write,
};
use tools::conn_monitor::commands::{MonitorRegistry, mon_save, mon_start, mon_stop};
use tools::cron_builder::commands::{cron_analyze, cron_explain, cron_render, cron_save_text};
use tools::debug_flow::commands::{flow_parse, flow_read_file};
use tools::dhcp_monitor::commands::{DhcpRegistry, dhcp_interfaces, dhcp_monitor, dhcp_stop};
use tools::dig::commands::dig_query;
use tools::dns_analyzer::commands::dns_analyze;
use tools::dns_bench::commands::{
    BenchRegistry, dns_bench_cancel, dns_bench_defaults, dns_bench_run,
};
use tools::email_analyzer::commands::{
    email_analyze, email_blocklist_check, email_blocklists, email_ip_owner, email_open,
};
use tools::encoder::commands::codec_run;
use tools::event_ids::commands::{event_ids_codes, event_ids_groups, event_ids_search};
use tools::event_log::commands::{
    EventLogRegistry, evtlog_cancel, evtlog_close, evtlog_export_rows, evtlog_load, evtlog_query,
    evtlog_record,
};
use tools::fgt_session::commands::session_parse;
use tools::fgt_sniffer::commands::{fgt_parse, fgt_read_file, fgt_save};
use tools::filter_builder::commands::filter_build;
use tools::format_validator::commands::{
    fv_convert, fv_detect, fv_format, fv_minify, fv_read_file, fv_save_file, fv_validate,
};
use tools::fortinet_builder::commands::{
    fortinet_bpf_add, fortinet_bpf_preset, fortinet_build, fortinet_offload_snippet,
    fortinet_save_text,
};
use tools::ftp_server::commands::{FtpRegistry, ftp_local_addresses, ftp_start, ftp_stop};
use tools::grep_builder::commands::{grep_build, grep_preview};
use tools::hashes::commands::{HashRegistry, hash_compare, hash_file, hash_stop, hash_text};
use tools::health_report::commands::{health_cancel, health_run, health_services, health_summary};
use tools::http_client::commands::http_send;
use tools::http_server::commands::{
    HttpRegistry, http_server_cert, http_server_check_cert, http_server_host_info,
    http_server_regenerate_cert, http_server_save_log, http_server_start, http_server_stop,
};
use tools::ioc::commands::{ioc_extract, ioc_transform};
use tools::iperf::commands::{IperfRegistry, iperf_client, iperf_detect, iperf_server, iperf_stop};
use tools::ipsec_debug::commands::{ipsec_debug_analyze, ipsec_debug_read_file};
use tools::jwt_saml::commands::{jwt_inspect, saml_inspect, saml_read_file, saml_scan};
use tools::ldaps_tester::commands::{LdapsRegistry, ldaps_cancel, ldaps_test};
use tools::list_tools::commands::{list_compare, list_process, list_save_text};
use tools::lldp::commands::{LldpRegistry, lldp_listen, lldp_read_file, lldp_status, lldp_stop};
use tools::lorem::commands::lorem_generate;
use tools::mac_vendor::commands::{
    mac_db_check, mac_db_download, mac_db_info, mac_db_reset, mac_lookup,
};
use tools::mib_browser::commands::{
    MibLibrary, mib_children, mib_detail, mib_import, mib_import_folder, mib_library, mib_remove,
    mib_search,
};
use tools::mtu_calc::commands::mtu_calculate;
use tools::net_snapshot::commands::{
    snap_compare, snap_delete, snap_export_file, snap_get, snap_import_file, snap_label, snap_list,
    snap_take,
};
use tools::ntp_check::commands::ntp_check;
use tools::obfuscator::commands::{obfuscate_restore, obfuscate_text};
use tools::pcap_inspector::commands::{
    PcapRegistry, pcap_cancel, pcap_close, pcap_extract, pcap_extract_save, pcap_open,
    pcap_open_external, pcap_packet, pcap_query, pcap_sanitize,
};
use tools::permissions::commands::{perm_acl, perm_icacls, perm_mode, perm_umask};
use tools::ping_sweep::commands::{
    PingSweepRegistry, ping_broadcast, ping_sweep, ping_sweep_cancel, ping_sweep_count,
    ping_sweep_info,
};
use tools::port_mapper::commands::{PortMapRegistry, port_map, port_map_cancel, port_map_save};
use tools::port_scanner::commands::{ScanRegistry, port_scan, port_scan_cancel};
use tools::regex_builder::commands::{regex_recipes, regex_replace, regex_test};
use tools::remote_launch::commands::{remote_clients, remote_launch, vnc_check};
use tools::script_decoder::commands::{script_decode, script_read_file};
use tools::serial_console::commands::{
    SerialRegistry, serial_break, serial_close, serial_list_ports, serial_log_start,
    serial_log_stop, serial_open, serial_set_lines, serial_write,
};
use tools::service_browser::commands::{BrowseRegistry, service_browse, service_browse_stop};
use tools::sftp::commands::{
    SftpRegistry, sftp_cancel, sftp_close, sftp_connect, sftp_download, sftp_list, sftp_mkdir,
    sftp_remove, sftp_rename, sftp_save_activity, sftp_upload,
};
use tools::sftp_server::commands::{
    SftpdRegistry, sftpd_host_key, sftpd_local_addrs, sftpd_regenerate_key, sftpd_save_log,
    sftpd_start, sftpd_stop,
};
use tools::shell_explain::commands::shell_explain;
use tools::sip_tester::commands::{
    SipRegistry, sip_alg_check, sip_dns_chain, sip_local_addrs, sip_ping, sip_reflector_start,
    sip_register, sip_resolve, sip_stop,
};
use tools::snmp_sweep::commands::{SweepRegistry, snmp_sweep, snmp_sweep_cancel};
use tools::snmp_trap::commands::{TrapRegistry, snmp_trap_start, snmp_trap_stop, snmp_trap_test};
use tools::snmp_walk::commands::{
    MibState, SnmpRegistry, snmp_load_mib, snmp_mib_info, snmp_walk, snmp_walk_cancel,
};
use tools::socket_tools::commands::{
    SocketRegistry, sock_listen, sock_send, sock_stop, sock_timing,
};
use tools::speed_test::commands::{
    speed_builtin, speed_cancel, speed_custom, speed_librespeed, speed_run, speed_save,
};
use tools::ssh::commands::{
    SshRegistry, ssh_close, ssh_connect, ssh_forget_host, ssh_key_generate, ssh_keys_list,
    ssh_resize, ssh_secret_delete, ssh_secret_has, ssh_secret_set, ssh_write,
};
use tools::subnet_calculator::commands::{
    cidr_aggregate, cidr_compare, subnet_calculate, subnet_split, ula_generate, ula_subnets,
};
use tools::syslog_server::commands::{
    SyslogRegistry, syslog_save, syslog_send, syslog_start, syslog_stop,
};
use tools::tftp_server::commands::{TftpRegistry, tftp_start, tftp_stop};
use tools::timestamp::commands::{
    ts_between, ts_convert, ts_duration, ts_duration_sum, ts_meeting, ts_now,
};
use tools::tls_inspector::commands::{tls_decode, tls_decode_file, tls_inspect, tls_test_suites};
use tools::traceroute::commands::{TraceRegistry, trace_method, trace_run, trace_stop};
use tools::traffic_gen::commands::{
    TrafficRegistry, traffic_generate, traffic_load_pcap, traffic_replay, traffic_stop,
};
use tools::ua_parser::commands::{ua_parse, ua_read_file, ua_save_file};
use tools::vendor_builder::commands::{cisco_ftd_build, cisco_ios_build, panos_build};
use tools::wake_on_lan::commands::{WolRegistry, wol_check, wol_interfaces, wol_send, wol_stop};
use tools::whois::commands::whois_lookup;
use tools::wifi_scan::commands::{wifi_location, wifi_request_location, wifi_scan};
use tools::wifi_survey::commands::{
    survey_aps, survey_heatmap, survey_open, survey_read_image, survey_save, survey_scan,
};
use tools::wireless::commands::{
    rf_convert, rf_link_budget, rf_materials, wifi_airtime, wifi_beacons, wifi_channel_check,
    wifi_channel_plan, wifi_codes, wifi_rate_table,
};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            use tauri::Manager;
            if let Ok(dir) = app.path().app_data_dir() {
                tools::mac_vendor::set_data_dir(dir);
            }
            tools::mib_browser::commands::load_at_startup(app.handle());
            #[cfg(target_os = "macos")]
            quit::install_menu(app.handle())?;
            Ok(())
        })
        .on_menu_event(|app, event| {
            if event.id() == quit::QUIT_MENU_ID {
                quit::request_quit(app);
            }
        })
        .manage(quit::QuitGuard::default())
        .manage(ScanRegistry::default())
        .manage(PingSweepRegistry::default())
        .manage(BenchRegistry::default())
        .manage(LdapsRegistry::default())
        .manage(TrafficRegistry::default())
        .manage(PcapRegistry::default())
        .manage(CallRegistry::default())
        .manage(HashRegistry::default())
        .manage(MonitorRegistry::default())
        .manage(IperfRegistry::default())
        .manage(LldpRegistry::default())
        .manage(SocketRegistry::default())
        .manage(SyslogRegistry::default())
        .manage(TrapRegistry::default())
        .manage(MibLibrary::default())
        .manage(TftpRegistry::default())
        .manage(FtpRegistry::default())
        .manage(HttpRegistry::default())
        .manage(SftpdRegistry::default())
        .manage(SipRegistry::default())
        .manage(SnmpRegistry::default())
        .manage(MibState::default())
        .manage(SweepRegistry::default())
        .manage(PortMapRegistry::default())
        .manage(DhcpRegistry::default())
        .manage(EventLogRegistry::default())
        .manage(WolRegistry::default())
        .manage(BrowseRegistry::default())
        .manage(TraceRegistry::default())
        .manage(StoreLock::default())
        .manage(SshRegistry::default())
        .manage(SftpRegistry::default())
        .manage(SerialRegistry::default())
        .manage(ProjectsLock::default())
        .invoke_handler(tauri::generate_handler![
            update_kind,
            cidr_aggregate,
            cidr_compare,
            subnet_calculate,
            subnet_split,
            ula_generate,
            ula_subnets,
            regex_test,
            regex_replace,
            regex_recipes,
            grep_build,
            grep_preview,
            mac_lookup,
            mtu_calculate,
            lorem_generate,
            list_process,
            list_compare,
            list_save_text,
            ntp_check,
            pcap_open,
            pcap_cancel,
            pcap_close,
            pcap_query,
            pcap_packet,
            pcap_open_external,
            pcap_sanitize,
            pcap_extract,
            pcap_extract_save,
            call_open,
            call_cancel,
            call_close,
            call_detail,
            call_message,
            call_save_audio,
            mac_db_info,
            mac_db_check,
            mac_db_download,
            mac_db_reset,
            fgt_parse,
            filter_build,
            fgt_save,
            fgt_read_file,
            diff_compare,
            diff_read_file,
            fv_validate,
            fv_detect,
            fv_format,
            fv_minify,
            fv_convert,
            fv_read_file,
            fv_save_file,
            diff_save,
            report_export,
            report_redact_preview,
            report_save_image,
            ssh_connect,
            ssh_write,
            ssh_resize,
            ssh_close,
            ssh_secret_set,
            ssh_secret_has,
            ssh_secret_delete,
            ssh_forget_host,
            ssh_keys_list,
            ssh_key_generate,
            serial_list_ports,
            serial_open,
            serial_write,
            serial_break,
            serial_set_lines,
            serial_close,
            serial_log_start,
            serial_log_stop,
            sftp_connect,
            sftp_close,
            sftp_list,
            sftp_mkdir,
            sftp_rename,
            sftp_remove,
            sftp_cancel,
            sftp_save_activity,
            sftp_download,
            sftp_upload,
            remote_clients,
            remote_launch,
            vnc_check,
            script_decode,
            shell_explain,
            obfuscate_text,
            obfuscate_restore,
            script_read_file,
            project_list,
            project_create,
            project_get,
            project_update,
            project_delete,
            project_add,
            project_export,
            project_redact_preview,
            project_note_save,
            project_note_delete,
            project_checklist_save,
            project_checklist_delete,
            dig_query,
            dns_analyze,
            port_scan,
            port_scan_cancel,
            ping_sweep,
            ping_sweep_cancel,
            ping_sweep_count,
            ping_sweep_info,
            ping_broadcast,
            cert_read_file,
            cert_inspect,
            cert_export,
            dns_bench_defaults,
            dns_bench_run,
            dns_bench_cancel,
            syslog_start,
            syslog_stop,
            syslog_save,
            syslog_send,
            tftp_start,
            tftp_stop,
            ftp_start,
            ftp_stop,
            ftp_local_addresses,
            http_server_host_info,
            http_server_cert,
            http_server_regenerate_cert,
            http_server_check_cert,
            http_server_start,
            http_server_stop,
            http_server_save_log,
            sftpd_start,
            sftpd_stop,
            sftpd_host_key,
            sftpd_regenerate_key,
            sftpd_local_addrs,
            sftpd_save_log,
            sip_dns_chain,
            sip_resolve,
            sip_local_addrs,
            sip_ping,
            sip_register,
            sip_alg_check,
            sip_reflector_start,
            sip_stop,
            snmp_walk,
            snmp_walk_cancel,
            snmp_load_mib,
            snmp_trap_start,
            mib_library,
            wifi_channel_plan,
            wifi_channel_check,
            rf_link_budget,
            rf_convert,
            rf_materials,
            wifi_rate_table,
            wifi_airtime,
            wifi_beacons,
            wifi_codes,
            wifi_scan,
            survey_scan,
            ipsec_debug_analyze,
            ipsec_debug_read_file,
            event_ids_search,
            event_ids_groups,
            event_ids_codes,
            cert_watch_run,
            cert_watch_cancel,
            cert_watch_csv,
            cert_watch_save_text,
            perm_mode,
            perm_umask,
            perm_acl,
            perm_icacls,
            cron_analyze,
            cron_explain,
            cron_render,
            cron_save_text,
            health_run,
            health_cancel,
            health_services,
            health_summary,
            templates_render,
            templates_existing,
            templates_write,
            templates_read_file,
            templates_save_text,
            cidr_plan,
            cidr_export,
            cidr_save_text,
            survey_heatmap,
            survey_aps,
            survey_read_image,
            survey_save,
            survey_open,
            wifi_location,
            wifi_request_location,
            mib_import,
            mib_import_folder,
            mib_remove,
            mib_children,
            mib_detail,
            mib_search,
            snmp_trap_stop,
            snmp_trap_test,
            snmp_mib_info,
            snmp_sweep,
            snmp_sweep_cancel,
            port_map,
            port_map_cancel,
            port_map_save,
            dhcp_interfaces,
            dhcp_monitor,
            flow_parse,
            flow_read_file,
            session_parse,
            dhcp_stop,
            hash_text,
            hash_file,
            hash_stop,
            hash_compare,
            http_send,
            ioc_extract,
            ua_parse,
            ua_read_file,
            ua_save_file,
            jwt_inspect,
            saml_inspect,
            saml_scan,
            saml_read_file,
            ioc_transform,
            mon_start,
            mon_stop,
            mon_save,
            speed_builtin,
            speed_librespeed,
            speed_custom,
            speed_run,
            speed_cancel,
            speed_save,
            iperf_detect,
            iperf_client,
            iperf_server,
            iperf_stop,
            lldp_status,
            lldp_listen,
            lldp_stop,
            lldp_read_file,
            snap_take,
            snap_list,
            snap_get,
            snap_label,
            snap_delete,
            snap_compare,
            snap_export_file,
            snap_import_file,
            ts_convert,
            ts_now,
            ts_between,
            ts_duration,
            ts_duration_sum,
            ts_meeting,
            tls_decode,
            tls_decode_file,
            tls_inspect,
            tls_test_suites,
            ldaps_test,
            ldaps_cancel,
            traffic_generate,
            traffic_stop,
            traffic_load_pcap,
            traffic_replay,
            sock_send,
            sock_listen,
            sock_timing,
            sock_stop,
            evtlog_load,
            evtlog_cancel,
            evtlog_query,
            evtlog_record,
            evtlog_export_rows,
            evtlog_close,
            codec_run,
            email_analyze,
            email_open,
            email_blocklists,
            email_ip_owner,
            service_browse,
            service_browse_stop,
            whois_lookup,
            email_blocklist_check,
            wol_interfaces,
            wol_send,
            wol_check,
            wol_stop,
            trace_method,
            trace_run,
            trace_stop,
            store_load,
            store_save,
            quit::quit_guard_set,
            quit::app_quit,
            fortinet_build,
            fortinet_bpf_add,
            fortinet_bpf_preset,
            fortinet_offload_snippet,
            fortinet_save_text,
            cisco_ios_build,
            cisco_ftd_build,
            panos_build
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| quit::on_run_event(app, &event));
}
