#include <tinytest.h>
#include <threads/threads.h>

#define MESHD_NO_MAIN
#include "../../apps/meshd/meshd.c"

#ifdef _WIN32
#include <aclapi.h>
#else
#include <sys/stat.h>
#endif

static int meshd_test_set_private_key_permissions(const char *path,
                                                  int allow_everyone) {
#ifdef _WIN32
    BYTE token_user_buffer[512];
    HANDLE token = NULL;
    DWORD token_user_size = 0u;
    TOKEN_USER *token_user;
    EXPLICIT_ACCESSA entry;
    PACL acl = NULL;
    DWORD result;

    if (!path || allow_everyone ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return -1;
    }
    if (!GetTokenInformation(token, TokenUser, token_user_buffer,
                             sizeof(token_user_buffer), &token_user_size)) {
        CloseHandle(token);
        return -1;
    }
    token_user = (TOKEN_USER *)token_user_buffer;
    memset(&entry, 0, sizeof(entry));
    entry.grfAccessPermissions = GENERIC_ALL;
    entry.grfAccessMode = SET_ACCESS;
    entry.grfInheritance = NO_INHERITANCE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
    entry.Trustee.ptstrName = (LPSTR)token_user->User.Sid;
    result = SetEntriesInAclA(1u, &entry, NULL, &acl);
    if (result == ERROR_SUCCESS) {
        result = SetNamedSecurityInfoA(
            (LPSTR)path, SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            NULL, NULL, acl, NULL);
    }
    if (acl) {
        LocalFree(acl);
    }
    CloseHandle(token);
    return result == ERROR_SUCCESS ? 0 : -1;
#else
    return chmod(path, allow_everyone ? 0644 : 0600);
#endif
}

static void meshd_test_reset_signal_state(void) {
    g_running = 1;
#ifndef _WIN32
    g_status_flush_requested = 0;
#endif
}

static void test_task_model_separates_data_plane_and_node_control(void) {
    meshd_task_model_t task = {0};

    meshd_classify_mgmt_task("GET", "/v1/status", &task);
    check_equal(task.type, "mesh.status.snapshot");
    check_equal(task.layer, "mesh_data_plane");
    check_equal(task.impact, "read");
    check_false(task.requires_token);
    check_true(task.safe_to_retry);

    meshd_classify_mgmt_task("POST", "/v1/shutdown", &task);
    check_equal(task.type, "node.shutdown");
    check_equal(task.layer, "node_control");
    check_equal(task.impact, "mutating");
    check_true(task.requires_token);
    check_false(task.safe_to_retry);

    meshd_classify_mgmt_task("POST", "/v1/executions", &task);
    check_equal(task.type, "node.execution.submit");
    check_equal(task.layer, "node_execution");
    check_equal(task.impact, "mutating");
    check_true(task.requires_token);
    check_true(task.safe_to_retry);

    meshd_classify_mgmt_task(
        "GET",
        "/v1/executions/"
        "7171717171717171717171717171717171717171717171717171717171717171",
        &task);
    check_equal(task.type, "node.execution.query");
    check_equal(task.layer, "node_execution");
    check_equal(task.impact, "read");
    check_true(task.requires_token);
    check_true(task.safe_to_retry);
}

static void test_unknown_task_fails_closed(void) {
    meshd_task_model_t task = {0};

    meshd_classify_mgmt_task("POST", "/v1/unknown", &task);

    check_equal(task.type, "unknown");
    check_equal(task.layer, "unknown");
    check_equal(task.impact, "unknown");
    check_true(task.requires_token);
}

static void test_rpc_ui_is_static_htmx_over_authoritative_virtual_rpc(void) {
    meshd_task_model_t task = {0};
    const char *page;
    size_t page_size = 0u;

    meshd_classify_mgmt_task("GET", "/", &task);
    check_equal(task.type, "mesh.rpc-ui");
    check_equal(task.layer, "mesh_data_plane");
    check_false(task.requires_token);
    check_true(task.safe_to_retry);
    page = meshd_rpc_ui_page(&page_size);
    check_not_null(page);
    check(page_size > 0u);
    check_contains(page, "htmx.org@2.0.10");
    check_contains(page, "integrity=\"sha384-");
    check_contains(page, "hx-get=\"/v1/status\"");
    check_contains(page, "hx-post=\"/v1/shutdown\"");
    check_contains(page, "X-Meshd-Token");
    check_contains(page, "textContent=event.detail.xhr.responseText");
    check_null(strstr(page, "127.0.0.1"));
    check_null(strstr(page, "bind_host"));
}

static void test_task_response_preserves_the_control_contract(void) {
    meshd_task_model_t task = {
        "node.shutdown",
        "node_control",
        "mutating",
        1,
        0,
    };
    char response[512] = {0};

    check_equal(meshd_build_task_response_json(response,
                                                sizeof(response),
                                                "task-42",
                                                &task,
                                                1,
                                                "{\"action\":\"shutdown\"}",
                                                NULL,
                                                NULL),
                 0);
    check_contains(response, "\"ok\":true");
    check_contains(response, "\"id\":\"task-42\"");
    check_contains(response, "\"target_layer\":\"node_control\"");
    check_contains(response, "\"safe_to_retry\":false");
    check_contains(response, "\"result\":{\"action\":\"shutdown\"}");
}

static void test_task_response_rejects_truncated_json(void) {
    meshd_task_model_t task = {
        "mesh.status.snapshot",
        "mesh_data_plane",
        "read",
        0,
        1,
    };
    char response[32] = "stale";

    check_equal(meshd_build_task_response_json(response,
                                                sizeof(response),
                                                "task-oversized",
                                                &task,
                                                1,
                                                "{\"payload\":\"too-large\"}",
                                                NULL,
                                                NULL),
                 -1);
    check_equal(response, "");
}

static void test_rpc_listen_parser_accepts_unambiguous_ipv4_endpoints(void) {
    char host[64] = {0};
    uint16_t port = 0;

    check_equal(meshd_parse_host_port("127.0.0.1:29090",
                                       host,
                                       sizeof(host),
                                       &port),
                 0);
    check_equal(host, "127.0.0.1");
    check_equal(port, 29090);

    check_equal(meshd_parse_host_port(":29091",
                                       host,
                                       sizeof(host),
                                       &port),
                 0);
    check_equal(host, "127.0.0.1");
    check_equal(port, 29091);
}

static void test_rpc_listen_parser_rejects_ambiguous_endpoints(void) {
    char host[64] = "stale";
    char small_host[4] = "old";
    uint16_t port = 42;

    check_equal(meshd_parse_host_port("127.0.0.1:29090junk",
                                       host,
                                       sizeof(host),
                                       &port),
                 -1);
    check_equal(host, "");
    check_equal(port, 0);

    check_equal(meshd_parse_host_port("127.0.0.1:",
                                       host,
                                       sizeof(host),
                                       &port),
                 -1);
    check_equal(meshd_parse_host_port("127.0.0.1:65536",
                                       host,
                                       sizeof(host),
                                       &port),
                 -1);
    check_equal(meshd_parse_host_port("127.0.0.1:29090",
                                       small_host,
                                       sizeof(small_host),
                                       &port),
                 -1);
    check_equal(small_host, "");
    check_equal(port, 0);
}

static void test_rpc_service_endpoint_uses_only_the_virtual_address(void) {
    meshd_mgmt_server_t server = {0};

    snprintf(server.bind_host, sizeof(server.bind_host), "%s", "192.168.10.20");
    server.bind_port = 29090;

    check_equal(meshd_mgmt_configure_service_endpoint(&server,
                                                       NULL,
                                                       "10.42.0.9",
                                                       29090),
                 0);
    check_equal(server.virtual_host, "10.42.0.9");
    check_equal(server.service_port, 29090);
    check_equal(server.service_endpoint, "http://10.42.0.9:29090");
    check_null(strstr(server.service_endpoint, server.bind_host));
}

static meshd_service_resolve_result_t test_verified_service_resolver(
    void *context,
    const char node_id_hex[MESHD_NODE_ID_HEX_LENGTH + 1],
    meshd_verified_service_snapshot_t *out_snapshot) {
    const char *expected_node_id = (const char *)context;

    if (!expected_node_id || !out_snapshot ||
        strcmp(node_id_hex, expected_node_id) != 0) {
        return MESHD_SERVICE_RESOLVE_NOT_FOUND;
    }
    snprintf(out_snapshot->virtual_host,
             sizeof(out_snapshot->virtual_host),
             "%s",
             "node-b.mesh");
    snprintf(out_snapshot->virtual_ip,
             sizeof(out_snapshot->virtual_ip),
             "%s",
             "10.42.0.10");
    out_snapshot->port = 7878;
    out_snapshot->record_epoch = 7;
    out_snapshot->expires_at_ms = 9000;
    return MESHD_SERVICE_RESOLVE_OK;
}

static void test_node_resolve_exposes_only_verified_virtual_service(void) {
    static const char NODE_ID[] =
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";
    char path[96] = {0};
    char result[1024] = {0};
    meshd_mgmt_server_t server = {0};
    meshd_task_model_t task = {0};

    snprintf(path, sizeof(path), "/v1/node/resolve/%s", NODE_ID);
    server.resolve_service = test_verified_service_resolver;
    server.resolve_service_context = (void *)NODE_ID;

    meshd_classify_mgmt_task("GET", path, &task);
    check_equal(task.type, "node.resolve");
    check_equal(task.layer, "mesh_data_plane");
    check_true(task.requires_token);
    check_true(task.safe_to_retry);
    check_equal(meshd_resolve_node_service_json(&server,
                                                 path,
                                                 result,
                                                 sizeof(result)),
                 MESHD_SERVICE_RESOLVE_OK);
    check_contains(result, "\"virtual_host\":\"node-b.mesh\"");
    check_contains(result, "\"virtual_ip\":\"10.42.0.10\"");
    check_contains(result, "\"port\":7878");
    check_contains(result, "\"source\":\"verified_service_record\"");
    check_null(strstr(result, "bind"));
    check_null(strstr(result, "advertise"));
    check_null(strstr(result, "transport"));
}

static void test_node_resolve_fails_closed_without_verified_resolver(void) {
    static const char PATH[] =
        "/v1/node/resolve/"
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";
    char result[1024] = "stale";
    meshd_mgmt_server_t server = {0};

    check_equal(meshd_resolve_node_service_json(&server,
                                                 PATH,
                                                 result,
                                                 sizeof(result)),
                 MESHD_SERVICE_RESOLVE_UNAVAILABLE);
    check_equal(result, "");
    check_equal(meshd_parse_node_resolve_path(
                     "/v1/node/resolve/"
                     "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8F",
                     NULL),
                 -1);
}

static void test_status_publishes_rpc_service_not_internal_bind(void) {
    char status[MESHD_MGMT_RESPONSE_BUF_SIZE] = {0};

    memset(&g_config, 0, sizeof(g_config));
    memset(&g_mgmt_server, 0, sizeof(g_mgmt_server));
    g_mesh = NULL;
    g_started_ms = meshd_now_ms();
    snprintf(g_config.node_name, sizeof(g_config.node_name), "%s", "node-a");
    snprintf(g_config.network_id, sizeof(g_config.network_id), "%s", "mesh-a");
    snprintf(g_config.virtual_ip, sizeof(g_config.virtual_ip), "%s", "10.42.0.9");
    g_config.listen_port = 9000;
    snprintf(g_mgmt_server.bind_host,
             sizeof(g_mgmt_server.bind_host),
             "%s",
             "192.168.10.20");
    g_mgmt_server.bind_port = 29090;
    check_equal(meshd_mgmt_configure_service_endpoint(&g_mgmt_server,
                                                       NULL,
                                                       g_config.virtual_ip,
                                                       29090),
                 0);

    check_equal(meshd_build_status_json(status, sizeof(status)), 0);
    check_contains(status, "\"endpoint\":\"http://10.42.0.9:29090\"");
    check_contains(status, "\"virtual_host\":\"10.42.0.9\"");
    check_contains(status, "\"security\":{\"available\":false}");
    check_null(strstr(status, g_mgmt_server.bind_host));
}

static void test_status_exports_bounded_security_without_secret_material(void) {
    static const char identity_secret[] =
        "abababababababababababababababababababababababababababababababab";
    mesh_config_t mesh_config;
    meshd_status_context_t status_context = {0};
    char rpc_status[MESHD_MGMT_RESPONSE_BUF_SIZE] = {0};
    char file_status[MESHD_MGMT_RESPONSE_BUF_SIZE] = {0};
    char too_small[8] = {0};
    FILE *status_file;
    size_t bytes_read;
    size_t rpc_status_length;

    memset(&g_config, 0, sizeof(g_config));
    memset(&g_mgmt_server, 0, sizeof(g_mgmt_server));
    g_started_ms = meshd_now_ms();
    snprintf(g_config.node_name, sizeof(g_config.node_name), "%s",
             "security-status-node");
    snprintf(g_config.network_id, sizeof(g_config.network_id), "%s",
             "security-status-network");
    snprintf(g_config.virtual_ip, sizeof(g_config.virtual_ip), "%s",
             "10.42.0.10");
    snprintf(g_config.identity_secret_hex,
             sizeof(g_config.identity_secret_hex), "%s", identity_secret);
    g_config.virtual_prefix = 16;
    g_config.listen_port = 29091;

    mesh_config_init(&mesh_config);
    mesh_config.virtual_ip = g_config.virtual_ip;
    mesh_config.virtual_prefix = g_config.virtual_prefix;
    mesh_config.network_id = g_config.network_id;
    mesh_config.listen_port = g_config.listen_port;
    mesh_config.identity_secret_hex = identity_secret;
    g_mesh = mesh_create(&mesh_config);
    check_not_null(g_mesh);
    if (!g_mesh) {
        return;
    }

    check_equal(meshd_build_security_json(too_small, sizeof(too_small),
                                           g_mesh),
                 -1);
    check_equal(too_small[0], '\0');
    check_equal(meshd_build_status_json(rpc_status, sizeof(rpc_status)), 0);
    check_contains(rpc_status,
                       "\"security\":{\"available\":true");
    check_contains(
        rpc_status,
        "\"network_control\":{\"enabled\":false,\"available\":false}");
    check_contains(rpc_status, "\"wire_version\":2");
    check_contains(rpc_status, "\"rejection_counts\":{");
    check_contains(rpc_status, "\"handshake_latency\":{");
    check_contains(
        rpc_status,
        "\"bucket_upper_bounds_ms\":[1,5,10,25,50,100,250,500,1000,2500,5000,null]");
    rpc_status_length = strlen(rpc_status);
    check(rpc_status_length > 0U);
    if (rpc_status_length > 0U) {
        check_equal(rpc_status[rpc_status_length - 1U], '}');
    }
    check_null(strstr(rpc_status, identity_secret));
    check_null(strstr(rpc_status, "remote_noise_static"));
    check_null(strstr(rpc_status, "channel_binding"));
    check_null(strstr(rpc_status, "credential_digest"));

    status_file = tmpfile();
    check_not_null(status_file);
    if (status_file) {
        status_context.mesh = g_mesh;
        status_context.tunnel = NULL;
        meshd_write_status_json(status_file, &status_context);
        fflush(status_file);
        rewind(status_file);
        bytes_read = fread(file_status, 1, sizeof(file_status) - 1U,
                           status_file);
        file_status[bytes_read] = '\0';
        fclose(status_file);
        check(bytes_read < sizeof(file_status) - 1U);
        check(bytes_read > 1U);
        if (bytes_read > 1U) {
            check_equal(file_status[bytes_read - 2U], '}');
            check_equal(file_status[bytes_read - 1U], '\n');
        }
        check_contains(file_status, "\"snapshot_version\":2");
        check_contains(file_status,
                           "\"security\":{\"available\":true");
        check_contains(
            file_status,
            "\"network_control\":{\"enabled\":false,\"available\":false}");
        check_contains(file_status, "\"private_key_executor\":{");
        check_null(strstr(file_status, identity_secret));
    }

    mesh_destroy(g_mesh);
    g_mesh = NULL;
    memset(&g_config, 0, sizeof(g_config));
    memset(&g_mgmt_server, 0, sizeof(g_mgmt_server));
}

static void test_rpc_token_accepts_only_an_exact_header(void) {
    meshd_mgmt_server_t server = {0};

    snprintf(server.token, sizeof(server.token), "%s", "control-secret");

    check_true(meshd_check_token(
        &server,
        "POST /v1/shutdown HTTP/1.1\r\n"
        "x-meshd-token:\tcontrol-secret \r\n"
        "\r\n"));
    check_false(meshd_check_token(
        &server,
        "POST /v1/shutdown HTTP/1.1\r\n"
        "X-Fake-X-Meshd-Token: control-secret\r\n"
        "\r\n"));
    check_false(meshd_check_token(
        &server,
        "POST /v1/shutdown HTTP/1.1\r\n"
        "Content-Length: 29\r\n"
        "\r\n"
        "X-Meshd-Token: control-secret"));
    check_false(meshd_check_token(
        &server,
        "POST /v1/shutdown HTTP/1.1\r\n"
        "X-Meshd-Token: control-secret\r\n"
        "X-Meshd-Token: control-secret\r\n"
        "\r\n"));
}

static void test_rpc_token_is_optional_only_when_unconfigured(void) {
    meshd_mgmt_server_t server = {0};

    check_true(meshd_check_token(
        &server,
        "GET /v1/status HTTP/1.1\r\n"
        "\r\n"));

    snprintf(server.token, sizeof(server.token), "%s", "control-secret");
    check_false(meshd_check_token(
        &server,
        "POST /v1/shutdown HTTP/1.1\r\n"
        "\r\n"));
}

static void test_management_config_requires_complete_enrollment_material(void) {
    mesh_node_config_t config;

    mesh_node_config_init(&config);
    snprintf(config.mgmt_private_key_file,
             sizeof(config.mgmt_private_key_file),
             "%s",
             "management.key");
    check_false(mesh_node_config_management_enabled(&config));
    check_equal(mesh_node_config_validate(&config), -1);

    snprintf(config.identity_private_key_file,
             sizeof(config.identity_private_key_file),
             "%s",
             "transport.key");
    snprintf(config.mgmt_certificate_file,
             sizeof(config.mgmt_certificate_file),
             "%s",
             "management.cert");
    snprintf(config.mgmt_trusted_issuer_key_file,
             sizeof(config.mgmt_trusted_issuer_key_file),
             "%s",
             "management.issuer");
    snprintf(config.mgmt_mesh_id_hex,
             sizeof(config.mgmt_mesh_id_hex),
             "%064x",
             2);
    config.mgmt_first_record_epoch = 7u;
    check_false(mesh_node_config_management_enabled(&config));
    check_equal(mesh_node_config_validate(&config), -1);
    snprintf(config.mgmt_record_epoch_file,
             sizeof(config.mgmt_record_epoch_file),
             "%s",
             "management.epoch");
    check_true(mesh_node_config_management_enabled(&config));
    check_equal(mesh_node_config_validate(&config), 0);

    snprintf(config.mgmt_execution_grant_issuer_key_file,
             sizeof(config.mgmt_execution_grant_issuer_key_file),
             "%s",
             "execution-grant.issuer");
    check_true(mesh_node_config_management_enabled(&config));
    check_equal(mesh_node_config_validate(&config), 0);

    snprintf(config.identity_secret_hex,
             sizeof(config.identity_secret_hex),
             "%064x",
             1);
    check_equal(mesh_node_config_validate(&config), -1);
}

static void test_execution_issuer_requires_management_enrollment(void) {
    mesh_node_config_t config;

    mesh_node_config_init(&config);
    snprintf(config.mgmt_execution_grant_issuer_key_file,
             sizeof(config.mgmt_execution_grant_issuer_key_file),
             "%s",
             "execution-grant.issuer");
    check_false(mesh_node_config_management_enabled(&config));
    check_equal(mesh_node_config_validate(&config), -1);
}

static void test_network_control_config_is_default_off_and_fail_fast(void) {
    static const char valid_config[] =
        "identity_private_key_file: transport.key\n"
        "network_control_enabled: true\n"
        "network_control_port: 25000\n"
        "network_control_certificate_file: server.pem\n"
        "network_control_private_key_file: server.key\n"
        "network_control_client_ca_file: client-ca.pem\n"
        "network_control_identity: meshd:node-a\n"
        "network_control_expected_peer_identity: mesh-agent:node-a\n"
        "network_control_expected_peer_certificate_sha256: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "network_control_identity_policy_generation: 1\n"
        "network_control_mesh_id_hex: 0000000000000000000000000000000000000000000000000000000000000001\n"
        "network_control_provider_id_hex: 0000000000000000000000000000000000000000000000000000000000000002\n"
        "network_control_membership_issuer_id_hex: 0000000000000000000000000000000000000000000000000000000000000003\n"
        "network_control_membership_issuer_key_file: issuer.pub\n"
        "network_control_network_capacity: 8\n"
        "network_control_operation_capacity: 32\n"
        "network_control_channel_capacity: 64\n"
        "network_control_channel_max_retained_bytes: 1048576\n"
        "network_control_command_budget: 8\n"
        "network_control_send_budget: 8\n"
        "network_control_io_timeout_ms: 1500\n"
        "network_control_heartbeat_interval_ms: 500\n"
        "network_control_heartbeat_timeout_ms: 2000\n"
        "network_control_delete_drain_timeout_ms: 3000\n"
        "network_control_shutdown_drain_timeout_ms: 4000\n";
    mesh_node_config_t config;
    char *path;

    mesh_node_config_init(&config);
    check_false(mesh_node_config_network_control_enabled(&config));
    check_equal(mesh_node_config_validate(&config), 0);

    config.network_control_enabled = 1;
    check_equal(mesh_node_config_validate(&config), -1);
    snprintf(config.identity_private_key_file,
             sizeof(config.identity_private_key_file), "%s", "transport.key");
    snprintf(config.network_control_certificate_file,
             sizeof(config.network_control_certificate_file), "%s", "server.pem");
    snprintf(config.network_control_private_key_file,
             sizeof(config.network_control_private_key_file), "%s", "server.key");
    snprintf(config.network_control_client_ca_file,
             sizeof(config.network_control_client_ca_file), "%s", "client-ca.pem");
    snprintf(config.network_control_identity,
             sizeof(config.network_control_identity), "%s", "meshd:node-a");
    snprintf(config.network_control_expected_peer_identity,
             sizeof(config.network_control_expected_peer_identity), "%s",
             "mesh-agent:node-a");
    snprintf(config.network_control_expected_peer_certificate_sha256,
             sizeof(config.network_control_expected_peer_certificate_sha256),
             "%s",
             "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    config.network_control_identity_policy_generation = 1u;
    snprintf(config.network_control_mesh_id_hex,
             sizeof(config.network_control_mesh_id_hex), "%064x", 1);
    snprintf(config.network_control_provider_id_hex,
             sizeof(config.network_control_provider_id_hex), "%064x", 2);
    snprintf(config.network_control_membership_issuer_id_hex,
             sizeof(config.network_control_membership_issuer_id_hex), "%064x", 3);
    snprintf(config.network_control_membership_issuer_key_file,
             sizeof(config.network_control_membership_issuer_key_file), "%s",
             "network-membership.issuer");
    check_true(mesh_node_config_network_control_enabled(&config));
    check_equal(mesh_node_config_validate(&config), 0);

    config.network_control_command_budget =
        config.network_control_channel_capacity + 1u;
    check_equal(mesh_node_config_validate(&config), -1);
    config.network_control_command_budget =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_COMMAND_BUDGET;
    config.network_control_heartbeat_timeout_ms =
        config.network_control_heartbeat_interval_ms;
    check_equal(mesh_node_config_validate(&config), -1);

    path = tt_make_temp_file("meshd-network-control-config", ".yaml");
    check_not_null(path);
    if (!path) {
        return;
    }
    check_equal(tt_write_file(
                     path, "network_control_enabled: maybe\n",
                     sizeof("network_control_enabled: maybe\n") - 1u),
                 0);
    mesh_node_config_init(&config);
    check_equal(mesh_node_config_load(&config, path), -1);
    (void)tt_remove_file(path);
    free(path);

    path = tt_make_temp_file("meshd-network-control-valid", ".yaml");
    check_not_null(path);
    if (!path) {
        return;
    }
    check_equal(tt_write_file(path, valid_config,
                               sizeof(valid_config) - 1u),
                 0);
    mesh_node_config_init(&config);
    check_equal(mesh_node_config_load(&config, path), 0);
    check_equal(mesh_node_config_validate(&config), 0);
    check_true(mesh_node_config_network_control_enabled(&config));
    check_equal(config.network_control_port, 25000);
    check_equal(config.network_control_network_capacity, 8u);
    check_equal(config.network_control_operation_capacity, 32u);
    check_equal(config.network_control_channel_capacity, 64u);
    check_equal(config.network_control_channel_max_retained_bytes, 1048576u);
    check_equal(config.network_control_shutdown_drain_timeout_ms, 4000u);
    (void)tt_remove_file(path);
    free(path);
}

static void test_management_epoch_state_rejects_corrupt_data(void) {
    meshd_management_epoch_state_t state;
    char lock_path[SALTS_FS_MAX_PATH + 6];
    char *epoch_path = tt_make_temp_file("meshd-mgmt-epoch-corrupt", ".txt");

    check_not_null(epoch_path);
    if (!epoch_path) {
        return;
    }
    check_equal(tt_write_file(epoch_path, "not-an-epoch\n", 13u), 0);
    memset(&state, 0, sizeof(state));
    check_equal(meshd_management_epoch_open(&state, epoch_path, 1u), -1);
    check_false(state.initialized);
    snprintf(lock_path, sizeof(lock_path), "%s.lock", epoch_path);
    (void)tt_remove_file(epoch_path);
    (void)tt_remove_file(lock_path);
    free(epoch_path);
}

static void test_management_epoch_state_excludes_a_second_process(void) {
    meshd_management_epoch_state_t first;
    meshd_management_epoch_state_t second;
    char lock_path[SALTS_FS_MAX_PATH + 6];
    char *epoch_path = tt_make_temp_file("meshd-mgmt-epoch-lock", ".txt");

    check_not_null(epoch_path);
    if (!epoch_path) {
        return;
    }
    check_equal(tt_remove_file(epoch_path), 0);
    memset(&first, 0, sizeof(first));
    memset(&second, 0, sizeof(second));
    check_equal(meshd_management_epoch_open(&first, epoch_path, 10u), 0);
    check_equal(meshd_management_epoch_open(&second, epoch_path, 10u), -1);
    check_false(second.initialized);
    meshd_management_epoch_close(&first);
    check_equal(meshd_management_epoch_open(&second, epoch_path, 10u), 0);
    check_equal(second.next_epoch, 10u);
    meshd_management_epoch_close(&second);

    snprintf(lock_path, sizeof(lock_path), "%s.lock", epoch_path);
    (void)tt_remove_file(epoch_path);
    (void)tt_remove_file(lock_path);
    free(epoch_path);
}

static void test_management_hex_decoder_is_exact(void) {
    uint8_t bytes[2] = {0};

    check_equal(meshd_decode_hex_exact("0aFf", bytes, sizeof(bytes)), 0);
    check_equal(bytes[0], 0x0a);
    check_equal(bytes[1], 0xff);
    check_equal(meshd_decode_hex_exact("0af", bytes, sizeof(bytes)), -1);
    check_equal(meshd_decode_hex_exact("0axf", bytes, sizeof(bytes)), -1);
}

static int meshd_test_pick_loopback_ports(unsigned short *out_port1,
                                          unsigned short *out_port2) {
    struct sockaddr_in address1;
    struct sockaddr_in address2;
#ifdef _WIN32
    int address1_len = (int)sizeof(address1);
    int address2_len = (int)sizeof(address2);
    SOCKET socket1 = INVALID_SOCKET;
    SOCKET socket2 = INVALID_SOCKET;
    WSADATA winsock_data;
#else
    socklen_t address1_len = (socklen_t)sizeof(address1);
    socklen_t address2_len = (socklen_t)sizeof(address2);
    int socket1 = -1;
    int socket2 = -1;
#endif

    if (!out_port1 || !out_port2) {
        return -1;
    }
    *out_port1 = 0u;
    *out_port2 = 0u;
    memset(&address1, 0, sizeof(address1));
    memset(&address2, 0, sizeof(address2));
    address1.sin_family = AF_INET;
    address1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address2.sin_family = AF_INET;
    address2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef _WIN32
    if (WSAStartup(MAKEWORD(2, 2), &winsock_data) != 0) {
        return -1;
    }
#endif
    socket1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    socket2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#ifdef _WIN32
    if (socket1 == INVALID_SOCKET || socket2 == INVALID_SOCKET) {
        goto cleanup;
    }
#else
    if (socket1 < 0 || socket2 < 0) {
        goto cleanup;
    }
#endif
    if (bind(socket1, (struct sockaddr *)&address1, sizeof(address1)) != 0 ||
        getsockname(socket1, (struct sockaddr *)&address1, &address1_len) != 0 ||
        bind(socket2, (struct sockaddr *)&address2, sizeof(address2)) != 0 ||
        getsockname(socket2, (struct sockaddr *)&address2, &address2_len) != 0) {
        goto cleanup;
    }
    *out_port1 = ntohs(address1.sin_port);
    *out_port2 = ntohs(address2.sin_port);

cleanup:
#ifdef _WIN32
    if (socket2 != INVALID_SOCKET) {
        closesocket(socket2);
    }
    if (socket1 != INVALID_SOCKET) {
        closesocket(socket1);
    }
    WSACleanup();
#else
    if (socket2 >= 0) {
        close(socket2);
    }
    if (socket1 >= 0) {
        close(socket1);
    }
#endif
    return *out_port1 != 0u && *out_port2 != 0u ? 0 : -1;
}

static void meshd_test_hex_encode(const uint8_t *bytes,
                                  size_t bytes_len,
                                  char *output) {
    static const char HEX[] = "0123456789abcdef";
    size_t index;

    for (index = 0u; index < bytes_len; index++) {
        output[index * 2u] = HEX[bytes[index] >> 4u];
        output[index * 2u + 1u] = HEX[bytes[index] & 0x0fu];
    }
    output[bytes_len * 2u] = '\0';
}

static int meshd_test_write_hex_file(const char *path,
                                     const uint8_t *bytes,
                                     size_t bytes_len) {
    char *encoded;
    int result;

    encoded = (char *)malloc(bytes_len * 2u + 1u);
    if (!encoded) {
        return -1;
    }
    meshd_test_hex_encode(bytes, bytes_len, encoded);
    result = tt_write_file(path, encoded, bytes_len * 2u);
    free(encoded);
    return result;
}

static int meshd_test_issue_node_certificate(
    const uint8_t issuer_private_key[32],
    const uint8_t management_private_key[32],
    const uint8_t transport_peer_id[32],
    const uint8_t managed_node_id[32],
    const uint8_t mesh_id_hash[32],
    uint64_t serial,
    uint8_t certificate[MESH_MGMT_CERTIFICATE_V1_SIZE]) {
    mesh_mgmt_certificate_claims_v1_t claims;
    size_t certificate_len = 0u;
    uint64_t now_ms = realtime_ms();

    memset(&claims, 0, sizeof(claims));
    claims.principal_type = MESH_MGMT_PRINCIPAL_NODE;
    if (mesh_mgmt_ed25519_public_from_private(
            management_private_key, claims.management_key) !=
        MESH_MGMT_CRYPTO_OK) {
        return -1;
    }
    memcpy(claims.transport_peer_id, transport_peer_id,
           sizeof(claims.transport_peer_id));
    memcpy(claims.managed_node_id, managed_node_id,
           sizeof(claims.managed_node_id));
    memcpy(claims.mesh_id_hash, mesh_id_hash, sizeof(claims.mesh_id_hash));
    claims.roles = MESH_MGMT_ROLE_OPERATOR;
    claims.not_before_ms = now_ms - 1000u;
    claims.expires_at_ms = now_ms + 600000u;
    claims.serial = serial;
    claims.principal_epoch = 1u;
    return mesh_mgmt_certificate_issue_v1(
               &claims, issuer_private_key, certificate,
               MESH_MGMT_CERTIFICATE_V1_SIZE, &certificate_len) ==
                   MESH_MGMT_IDENTITY_OK &&
               certificate_len == MESH_MGMT_CERTIFICATE_V1_SIZE
           ? 0
           : -1;
}

typedef struct {
    mesh_mgmt_agent_runtime_v1_t *runtime;
    size_t disabled_response_count;
    size_t failure_count;
} meshd_test_disabled_runtime_context_t;

static void meshd_test_disabled_runtime_failure(
    void *context,
    p2p_peer_t *peer,
    mesh_mgmt_agent_router_result_t router_result,
    mesh_mgmt_p2p_peer_result_t peer_result) {
    meshd_test_disabled_runtime_context_t *runtime_context =
        (meshd_test_disabled_runtime_context_t *)context;

    (void)peer;
    (void)router_result;
    (void)peer_result;
    if (!runtime_context) {
        return;
    }
    runtime_context->failure_count++;
}

static int meshd_test_disabled_runtime_event(
    void *context,
    p2p_peer_t *peer,
    const uint8_t remote_transport_peer_id[P2P_KEY_SIZE],
    const mesh_mgmt_dispatch_event_v1_t *event) {
    meshd_test_disabled_runtime_context_t *runtime_context =
        (meshd_test_disabled_runtime_context_t *)context;

    (void)remote_transport_peer_id;
    if (!runtime_context || !runtime_context->runtime || !peer || !event) {
        return -1;
    }
    if (event->type !=
        MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_REQUEST_SHADOW) {
        return 0;
    }
    if (mesh_mgmt_agent_runtime_send_execution_disabled_from_event_v1(
            runtime_context->runtime, peer, event, realtime_ms()) !=
        MESH_MGMT_EXECUTION_DISABLED_RESPONDER_OK) {
        return -1;
    }
    runtime_context->disabled_response_count++;
    return 0;
}

static size_t meshd_test_make_execution_request(
    const uint8_t issuer_private_key[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    const uint8_t mesh_id[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    const uint8_t subject_key[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    const uint8_t target_node_id[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    uint64_t now_ms,
    uint8_t output[MESH_MGMT_EXECUTION_COMMAND_REQUEST_MAX_SIZE_V1]) {
    mesh_mgmt_execution_grant_v1_t grant;
    mesh_mgmt_execution_request_v1_t request;
    size_t output_size = 0u;

    memset(&grant, 0, sizeof(grant));
    memset(&request, 0, sizeof(request));
    grant.version = MESH_MGMT_EXECUTION_SCHEMA_V1;
    memset(grant.grant_id, 0x11, sizeof(grant.grant_id));
    memcpy(grant.mesh_id, mesh_id, sizeof(grant.mesh_id));
    grant.policy_epoch = 1u;
    memcpy(grant.subject_principal, subject_key,
           sizeof(grant.subject_principal));
    memcpy(grant.target_node_id, target_node_id,
           sizeof(grant.target_node_id));
    memset(grant.deployment_id, 0x21, sizeof(grant.deployment_id));
    grant.deployment_generation = 1u;
    memset(grant.package_digest, 0x31, sizeof(grant.package_digest));
    grant.operation = MESH_MGMT_EXECUTION_OPERATION_RUN_PRESTAGED_WASM;
    grant.capabilities = MESH_MGMT_EXECUTION_CAP_CORE;
    grant.max_limits.module_bytes = 1024u;
    grant.max_limits.stack_bytes = 1024u;
    grant.max_limits.linear_memory_bytes = 4096u;
    grant.max_limits.timeout_ms = 100u;
    grant.max_limits.control_flow_steps = 1000u;
    grant.max_limits.host_calls = 4u;
    grant.max_limits.copied_guest_bytes = 1024u;
    grant.max_limits.input_bytes = 64u;
    grant.max_limits.stdout_bytes = 64u;
    grant.max_limits.stderr_bytes = 64u;
    grant.not_before_ms = now_ms - 1000u;
    grant.expires_at_ms = now_ms + 90000u;
    if (mesh_mgmt_execution_grant_sign_v1(&grant, issuer_private_key) !=
        MESH_MGMT_EXECUTION_WIRE_OK) {
        return 0u;
    }

    request.version = MESH_MGMT_EXECUTION_SCHEMA_V1;
    memset(request.command_id, 0x41, sizeof(request.command_id));
    memcpy(request.grant_id, grant.grant_id, sizeof(request.grant_id));
    memcpy(request.target_node_id, grant.target_node_id,
           sizeof(request.target_node_id));
    memcpy(request.deployment_id, grant.deployment_id,
           sizeof(request.deployment_id));
    request.deployment_generation = grant.deployment_generation;
    memcpy(request.package_digest, grant.package_digest,
           sizeof(request.package_digest));
    request.input_kind = MESH_MGMT_EXECUTION_INPUT_INLINE;
    memset(request.input_digest, 0x51, sizeof(request.input_digest));
    memcpy(request.inline_input, "input", 5u);
    request.inline_input_size = 5u;
    request.input_length = 5u;
    request.output_mode = MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
    request.deadline_ms = now_ms + 60000u;
    memset(request.request_nonce, 0x61, sizeof(request.request_nonce));
    memset(request.correlation_id, 0x71, sizeof(request.correlation_id));
    if (mesh_mgmt_execution_command_request_encode_v1(
            &grant, &request, output,
            MESH_MGMT_EXECUTION_COMMAND_REQUEST_MAX_SIZE_V1,
            &output_size) != MESH_MGMT_EXECUTION_WIRE_OK) {
        return 0u;
    }
    return output_size;
}

static int meshd_test_prepare_management_templates(
    mesh_mgmt_peer_signer_config_v1_t *signer,
    mesh_mgmt_dispatch_config_v1_t *dispatch,
    const uint8_t management_private_key[32],
    const uint8_t trusted_issuer_key[32],
    const uint8_t execution_grant_issuer_key[32],
    const uint8_t mesh_id_hash[32],
    const uint8_t transport_peer_id[32],
    const uint8_t managed_node_id[32],
    const uint8_t certificate[MESH_MGMT_CERTIFICATE_V1_SIZE]) {
    uint8_t management_public_key[32];

    memset(signer, 0, sizeof(*signer));
    memset(dispatch, 0, sizeof(*dispatch));
    if (mesh_mgmt_ed25519_public_from_private(
            management_private_key, management_public_key) !=
            MESH_MGMT_CRYPTO_OK ||
        mesh_mgmt_blake2b_256(trusted_issuer_key, 32u,
                              signer->hello.issuer_chain_hash) !=
            MESH_MGMT_CRYPTO_OK) {
        return -1;
    }
    memcpy(signer->private_key, management_private_key,
           sizeof(signer->private_key));
    memcpy(signer->trusted_issuer_key, trusted_issuer_key,
           sizeof(signer->trusted_issuer_key));
    memcpy(signer->expected_mesh_id_hash, mesh_id_hash,
           sizeof(signer->expected_mesh_id_hash));
    memcpy(signer->local_transport_peer_id, transport_peer_id,
           sizeof(signer->local_transport_peer_id));
    signer->hello.major = MESH_MGMT_MAJOR_V1;
    signer->hello.min_minor = MESH_MGMT_MINOR_V1;
    signer->hello.max_minor = MESH_MGMT_MINOR_V1;
    signer->hello.features =
        MESH_MGMT_FEATURE_MEMBERSHIP |
        MESH_MGMT_FEATURE_TARGETED_RPC |
        MESH_MGMT_FEATURE_NODE_EXECUTION;
    signer->hello.platform = MESH_MGMT_PLATFORM_OTHER;
    memcpy(signer->hello.build_version, "meshd-test", 10u);
    signer->hello.build_version_len = 10u;
    memcpy(signer->hello.certificate, certificate,
           sizeof(signer->hello.certificate));
    signer->hello.principal_type = MESH_MGMT_PRINCIPAL_NODE;
    memcpy(signer->hello.management_key, management_public_key,
           sizeof(signer->hello.management_key));
    memcpy(signer->hello.managed_node_id, managed_node_id,
           sizeof(signer->hello.managed_node_id));
    memset(signer->hello.connection_id, 0x71,
           sizeof(signer->hello.connection_id));
    signer->hello.max_frame = MESH_MGMT_FRAME_MAX;
    signer->hello.max_digest_entries = 64u;
    signer->hello.max_delta_batch = 32u;
    memset(signer->session_id, 0x61, sizeof(signer->session_id));
    signer->incarnation = realtime_ms();
    signer->first_sequence = 1u;
    signer->frame_ttl_ms = MESHD_MGMT_FRAME_TTL_MS;

    memcpy(dispatch->session.expected_mesh_id_hash, mesh_id_hash,
           sizeof(dispatch->session.expected_mesh_id_hash));
    memcpy(dispatch->session.trusted_issuer_key, trusted_issuer_key,
           sizeof(dispatch->session.trusted_issuer_key));
    dispatch->session.min_minor = MESH_MGMT_MINOR_V1;
    dispatch->session.max_minor = MESH_MGMT_MINOR_V1;
    dispatch->session.features = signer->hello.features;
    memcpy(dispatch->session.connection_id, signer->hello.connection_id,
           sizeof(dispatch->session.connection_id));
    dispatch->session.max_frame = signer->hello.max_frame;
    dispatch->session.max_digest_entries = 64u;
    dispatch->session.max_delta_batch = 32u;
    dispatch->replay.capacity = MESHD_MGMT_REPLAY_CAPACITY;
    dispatch->replay.ttl_ms = MESHD_MGMT_REPLAY_TTL_MS;
    dispatch->enable_node_execution_shadow = 1u;
    memcpy(dispatch->node_execution_grant_issuer_key,
           execution_grant_issuer_key,
           sizeof(dispatch->node_execution_grant_issuer_key));
    mesh_mgmt_crypto_wipe(management_public_key,
                          sizeof(management_public_key));
    return 0;
}

static void test_production_management_loader_resolves_remote_signed_service(void) {
    static const uint8_t ISSUER_PRIVATE_KEY[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    };
    static const uint8_t MANAGEMENT_KEY1[32] = {
        1u, 3u, 5u, 7u, 9u, 11u, 13u, 15u,
        17u, 19u, 21u, 23u, 25u, 27u, 29u, 31u,
        2u, 4u, 6u, 8u, 10u, 12u, 14u, 16u,
        18u, 20u, 22u, 24u, 26u, 28u, 30u, 32u,
    };
    static const uint8_t MANAGEMENT_KEY2[32] = {
        32u, 30u, 28u, 26u, 24u, 22u, 20u, 18u,
        16u, 14u, 12u, 10u, 8u, 6u, 4u, 2u,
        31u, 29u, 27u, 25u, 23u, 21u, 19u, 17u,
        15u, 13u, 11u, 9u, 7u, 5u, 3u, 1u,
    };
    static const uint8_t EXECUTION_GRANT_PRIVATE_KEY[32] = {
        0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u,
        0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u,
        0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u,
        0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u, 0x81u,
    };
    mesh_config_t mesh_config1;
    mesh_config_t mesh_config2;
    mesh_node_config_t daemon_config1;
    mesh_network_t *mesh1 = NULL;
    mesh_network_t *mesh2 = NULL;
    mesh_mgmt_peer_signer_config_v1_t signer2;
    mesh_mgmt_dispatch_config_v1_t dispatch2;
    mesh_mgmt_agent_runtime_config_v1_t runtime_config2;
    mesh_mgmt_agent_runtime_v1_t runtime2;
    meshd_test_disabled_runtime_context_t disabled_runtime_context2;
    mesh_mgmt_agent_router_identity_snapshot_v1_t identity_snapshot;
    mesh_mgmt_execution_rpc_binding_v1_t execution_binding;
    mesh_mgmt_execution_rpc_completion_v1_t execution_completion;
    mesh_mgmt_service_publish_v1_t service;
    meshd_verified_service_snapshot_t resolved;
    const char *bootstraps2[1];
    char endpoint1[64];
    char transport_secret_hex1[65];
    char transport_secret_hex2[65];
    char transport_peer_id_hex1[65];
    char transport_peer_id_hex2[65];
    char mesh_id_hex[65];
    char managed_node_id2_hex[65];
    char *transport_key_path = NULL;
    char *management_key_path = NULL;
    char *certificate_path = NULL;
    char *issuer_path = NULL;
    char *execution_issuer_path = NULL;
    char *epoch_path = NULL;
    uint8_t transport_secret1[32];
    uint8_t transport_secret2[32];
    uint8_t transport_peer_id1[32];
    uint8_t transport_peer_id2[32];
    uint8_t managed_node_id1[32];
    uint8_t managed_node_id2[32];
    uint8_t mesh_id_hash[32];
    uint8_t issuer_public_key[32];
    uint8_t execution_grant_public_key[32];
    uint8_t management_public_key1[32];
    uint8_t certificate1[MESH_MGMT_CERTIFICATE_V1_SIZE];
    uint8_t certificate2[MESH_MGMT_CERTIFICATE_V1_SIZE];
    uint8_t execution_payload[
        MESH_MGMT_EXECUTION_COMMAND_REQUEST_MAX_SIZE_V1];
    size_t execution_payload_size = 0u;
    uint64_t record_epoch = 0u;
    uint64_t local_record_epoch = 0u;
    uint64_t deadline;
    unsigned short port1 = 0u;
    unsigned short port2 = 0u;
    int management1_started = 0;
    int runtime2_initialized = 0;
    int runtime2_started = 0;
    int mesh1_started = 0;
    int mesh2_started = 0;
    int sessions_established = 0;
    int execution_completed = 0;
    meshd_service_resolve_result_t resolve_result =
        MESHD_SERVICE_RESOLVE_NOT_FOUND;
    const char *mesh1_trusted_node_ids[1] = {transport_peer_id_hex2};
    const char *mesh2_trusted_node_ids[1] = {transport_peer_id_hex1};

    memset(&signer2, 0, sizeof(signer2));
    memset(&dispatch2, 0, sizeof(dispatch2));
    memset(&runtime_config2, 0, sizeof(runtime_config2));
    memset(&runtime2, 0, sizeof(runtime2));
    memset(&disabled_runtime_context2, 0,
           sizeof(disabled_runtime_context2));
    memset(&identity_snapshot, 0, sizeof(identity_snapshot));
    memset(&execution_binding, 0, sizeof(execution_binding));
    memset(&execution_completion, 0, sizeof(execution_completion));
    memset(&service, 0, sizeof(service));
    memset(&resolved, 0, sizeof(resolved));
    memset(transport_secret1, 0x11, sizeof(transport_secret1));
    memset(transport_secret2, 0x22, sizeof(transport_secret2));
    memset(managed_node_id1, 0x51, sizeof(managed_node_id1));
    memset(managed_node_id2, 0x52, sizeof(managed_node_id2));
    memset(mesh_id_hash, 0x42, sizeof(mesh_id_hash));
    meshd_test_hex_encode(transport_secret1, sizeof(transport_secret1),
                          transport_secret_hex1);
    meshd_test_hex_encode(transport_secret2, sizeof(transport_secret2),
                          transport_secret_hex2);
    check_equal(p2p_public_key_from_private_key(transport_secret1,
                                                 transport_peer_id1),
                 P2P_OK);
    check_equal(p2p_public_key_from_private_key(transport_secret2,
                                                 transport_peer_id2),
                 P2P_OK);
    meshd_test_hex_encode(transport_peer_id1, sizeof(transport_peer_id1),
                          transport_peer_id_hex1);
    meshd_test_hex_encode(transport_peer_id2, sizeof(transport_peer_id2),
                          transport_peer_id_hex2);
    meshd_test_hex_encode(mesh_id_hash, sizeof(mesh_id_hash), mesh_id_hex);
    meshd_test_hex_encode(managed_node_id2, sizeof(managed_node_id2),
                          managed_node_id2_hex);

    check_equal(meshd_test_pick_loopback_ports(&port1, &port2), 0);
    if (port1 == 0u || port2 == 0u) {
        goto cleanup;
    }
    snprintf(endpoint1, sizeof(endpoint1), "127.0.0.1:%u",
             (unsigned int)port1);
    bootstraps2[0] = endpoint1;

    mesh_config_init(&mesh_config1);
    mesh_config1.virtual_ip = "10.42.40.1";
    mesh_config1.listen_port = (int)port1;
    mesh_config1.advertise_ip = "127.0.0.1";
    mesh_config1.identity_secret_hex = transport_secret_hex1;
    mesh_config1.peer_allow_node_ids = mesh1_trusted_node_ids;
    mesh_config1.peer_allow_node_id_count = 1;
    mesh_config1.network_id = "meshd-management-e2e";
    mesh_config_init(&mesh_config2);
    mesh_config2.virtual_ip = "10.42.40.2";
    mesh_config2.listen_port = (int)port2;
    mesh_config2.advertise_ip = "127.0.0.1";
    mesh_config2.identity_secret_hex = transport_secret_hex2;
    mesh_config2.peer_allow_node_ids = mesh2_trusted_node_ids;
    mesh_config2.peer_allow_node_id_count = 1;
    mesh_config2.network_id = "meshd-management-e2e";
    mesh_config2.bootstrap_peers = bootstraps2;
    mesh_config2.bootstrap_count = 1;
    mesh1 = mesh_create(&mesh_config1);
    mesh2 = mesh_create(&mesh_config2);
    check_not_null(mesh1);
    check_not_null(mesh2);
    if (!mesh1 || !mesh2) {
        goto cleanup;
    }
    check_equal(
        p2p_node_get_public_key(mesh_mgmt_mesh_borrow_p2p_node_v1(mesh1),
                                transport_peer_id1),
        P2P_OK);
    check_equal(
        p2p_node_get_public_key(mesh_mgmt_mesh_borrow_p2p_node_v1(mesh2),
                                transport_peer_id2),
        P2P_OK);
    check_equal(mesh_mgmt_ed25519_public_from_private(
                     ISSUER_PRIVATE_KEY, issuer_public_key),
                 MESH_MGMT_CRYPTO_OK);
    check_equal(mesh_mgmt_ed25519_public_from_private(
                     EXECUTION_GRANT_PRIVATE_KEY,
                     execution_grant_public_key),
                 MESH_MGMT_CRYPTO_OK);
    check_equal(mesh_mgmt_ed25519_public_from_private(
                     MANAGEMENT_KEY1, management_public_key1),
                 MESH_MGMT_CRYPTO_OK);
    check_equal(meshd_test_issue_node_certificate(
                     ISSUER_PRIVATE_KEY, MANAGEMENT_KEY1,
                     transport_peer_id1, managed_node_id1, mesh_id_hash,
                     1u, certificate1),
                 0);
    check_equal(meshd_test_issue_node_certificate(
                     ISSUER_PRIVATE_KEY, MANAGEMENT_KEY2,
                     transport_peer_id2, managed_node_id2, mesh_id_hash,
                     2u, certificate2),
                 0);

    transport_key_path = tt_make_temp_file("meshd-transport-key", ".hex");
    management_key_path = tt_make_temp_file("meshd-mgmt-key", ".hex");
    certificate_path = tt_make_temp_file("meshd-mgmt-cert", ".hex");
    issuer_path = tt_make_temp_file("meshd-mgmt-issuer", ".hex");
    execution_issuer_path =
        tt_make_temp_file("meshd-execution-issuer", ".hex");
    epoch_path = tt_make_temp_file("meshd-mgmt-epoch", ".txt");
    check_not_null(transport_key_path);
    check_not_null(management_key_path);
    check_not_null(certificate_path);
    check_not_null(issuer_path);
    check_not_null(execution_issuer_path);
    check_not_null(epoch_path);
    if (!transport_key_path || !management_key_path || !certificate_path || !issuer_path ||
        !execution_issuer_path || !epoch_path) {
        goto cleanup;
    }
    check_equal(tt_remove_file(epoch_path), 0);
    check_equal(meshd_test_write_hex_file(
                     transport_key_path, transport_secret1,
                     sizeof(transport_secret1)),
                 0);
    check_equal(meshd_test_set_private_key_permissions(transport_key_path, 0),
                 0);
    check_equal(meshd_test_write_hex_file(
                     management_key_path, MANAGEMENT_KEY1,
                     sizeof(MANAGEMENT_KEY1)),
                 0);
    check_equal(meshd_test_set_private_key_permissions(management_key_path, 0),
                 0);
    check_equal(meshd_test_write_hex_file(
                     certificate_path, certificate1, sizeof(certificate1)),
                 0);
    check_equal(meshd_test_write_hex_file(
                     issuer_path, issuer_public_key, sizeof(issuer_public_key)),
                 0);
    check_equal(meshd_test_write_hex_file(
                     execution_issuer_path, execution_grant_public_key,
                     sizeof(execution_grant_public_key)),
                 0);

    mesh_node_config_init(&daemon_config1);
    snprintf(daemon_config1.identity_private_key_file,
             sizeof(daemon_config1.identity_private_key_file), "%s",
             transport_key_path);
    snprintf(daemon_config1.mgmt_private_key_file,
             sizeof(daemon_config1.mgmt_private_key_file), "%s",
             management_key_path);
    snprintf(daemon_config1.mgmt_certificate_file,
             sizeof(daemon_config1.mgmt_certificate_file), "%s",
             certificate_path);
    snprintf(daemon_config1.mgmt_trusted_issuer_key_file,
             sizeof(daemon_config1.mgmt_trusted_issuer_key_file), "%s",
             issuer_path);
    snprintf(daemon_config1.mgmt_execution_grant_issuer_key_file,
             sizeof(daemon_config1.mgmt_execution_grant_issuer_key_file),
             "%s", execution_issuer_path);
    snprintf(daemon_config1.mgmt_mesh_id_hex,
             sizeof(daemon_config1.mgmt_mesh_id_hex), "%s", mesh_id_hex);
    daemon_config1.mgmt_first_record_epoch = 100u;
    snprintf(daemon_config1.mgmt_record_epoch_file,
             sizeof(daemon_config1.mgmt_record_epoch_file), "%s", epoch_path);
    check_equal(mesh_node_config_validate(&daemon_config1), 0);
    check_equal(meshd_management_start(mesh1, &daemon_config1), 0);
    management1_started = 1;
    check_equal(meshd_management_epoch_allocate(
                     &g_management_epoch_state, &local_record_epoch),
                 0);
    check_equal(local_record_epoch, 100u);
    meshd_management_stop();
    management1_started = 0;
    check_equal(meshd_management_start(mesh1, &daemon_config1), 0);
    management1_started = 1;
    check_equal(meshd_management_epoch_allocate(
                     &g_management_epoch_state, &local_record_epoch),
                 0);
    check_equal(local_record_epoch, 101u);

    check_equal(meshd_test_prepare_management_templates(
                     &signer2, &dispatch2, MANAGEMENT_KEY2,
                     issuer_public_key, execution_grant_public_key,
                     mesh_id_hash, transport_peer_id2, managed_node_id2,
                     certificate2),
                 0);
    disabled_runtime_context2.runtime = &runtime2;
    runtime_config2.shared_mesh = mesh2;
    runtime_config2.max_peers = 2u;
    runtime_config2.signer_template = &signer2;
    runtime_config2.dispatch_template = &dispatch2;
    runtime_config2.endpoint_capacity = 2u;
    runtime_config2.retry_base_ms = 10u;
    runtime_config2.retry_max_ms = 100u;
    runtime_config2.connect_timeout_ms = 8000u;
    runtime_config2.protocol_failure_limit = 2u;
    runtime_config2.first_endpoint_record_epoch = 200u;
    runtime_config2.first_service_record_epoch = 200u;
    runtime_config2.admit_peer = meshd_management_admit_peer;
    runtime_config2.on_event = meshd_test_disabled_runtime_event;
    runtime_config2.on_failure = meshd_test_disabled_runtime_failure;
    runtime_config2.callback_context = &disabled_runtime_context2;
    check_equal(mesh_mgmt_agent_runtime_init_v1(
                     &runtime2, &runtime_config2),
                 MESH_MGMT_AGENT_RUNTIME_OK);
    runtime2_initialized = 1;
    check_equal(mesh_mgmt_agent_runtime_start_v1(&runtime2),
                 MESH_MGMT_AGENT_RUNTIME_OK);
    runtime2_started = 1;
    check_equal(mesh_start(mesh1), MESH_OK);
    mesh1_started = 1;
    check_equal(mesh_start(mesh2), MESH_OK);
    mesh2_started = 1;

    deadline = monotonic_ms() + 8000u;
    while (monotonic_ms() < deadline) {
        mesh_poll(mesh1, 10);
        mesh_poll(mesh2, 10);
        if (mesh_mgmt_agent_router_identity_snapshot_v1(
                &g_management_runtime.router, managed_node_id2,
                &identity_snapshot) == MESH_MGMT_AGENT_ROUTER_OK &&
            mesh_mgmt_agent_router_identity_snapshot_v1(
                &runtime2.router, managed_node_id1,
                &identity_snapshot) == MESH_MGMT_AGENT_ROUTER_OK) {
            sessions_established = 1;
            break;
        }
        meshd_sleep_ms(1u);
    }
    check_true(sessions_established);
    if (!sessions_established) {
        goto cleanup;
    }
    check_equal(disabled_runtime_context2.failure_count, 0u);

    service.address_family = MESH_MGMT_SERVICE_ADDRESS_IPV4;
    check_equal(inet_pton(AF_INET, "10.42.40.2",
                           service.virtual_address),
                 1);
    service.dns_name = "node-b.mesh";
    service.port = 7878u;
    check_equal(mesh_mgmt_agent_runtime_publish_cached_service_v1(
                     &runtime2, &service, &record_epoch),
                 MESH_MGMT_AGENT_RUNTIME_OK);
    check_equal(record_epoch, 200u);

    deadline = monotonic_ms() + 8000u;
    while (monotonic_ms() < deadline) {
        mesh_poll(mesh1, 10);
        mesh_poll(mesh2, 10);
        resolve_result = meshd_management_resolve_service(
            &g_management_runtime, managed_node_id2_hex, &resolved);
        if (resolve_result == MESHD_SERVICE_RESOLVE_OK) {
            break;
        }
        meshd_sleep_ms(1u);
    }
    check_equal(resolve_result, MESHD_SERVICE_RESOLVE_OK);
    check_equal(resolved.virtual_host, "node-b.mesh");
    check_equal(resolved.virtual_ip, "10.42.40.2");
    check_equal(resolved.port, 7878u);
    check_equal(resolved.record_epoch, 200u);

    execution_payload_size = meshd_test_make_execution_request(
        EXECUTION_GRANT_PRIVATE_KEY, mesh_id_hash, management_public_key1,
        managed_node_id2, realtime_ms(), execution_payload);
    check_true(execution_payload_size > 0u);
    if (execution_payload_size == 0u) {
        goto cleanup;
    }
    check_equal(mesh_mgmt_execution_rpc_control_submit_v1(
                     &g_execution_rpc_control, execution_payload,
                     execution_payload_size, &execution_binding),
                 MESH_MGMT_EXECUTION_RPC_CONTROL_OK);

    deadline = monotonic_ms() + 8000u;
    while (monotonic_ms() < deadline) {
        mesh_poll(mesh1, 10);
        mesh_poll(mesh2, 10);
        if (mesh_mgmt_execution_rpc_control_get_v1(
                &g_execution_rpc_control, execution_binding.correlation_id,
                &execution_completion) ==
                MESH_MGMT_EXECUTION_RPC_CONTROL_OK &&
            execution_completion.state == MESH_MGMT_EXECUTION_RPC_STATUS) {
            execution_completed = 1;
            break;
        }
        meshd_sleep_ms(1u);
    }
    check_true(execution_completed);
    check_equal(execution_completion.response.kind,
                 MESH_MGMT_KIND_COMMAND_STATUS);
    check_equal(execution_completion.response.status.code,
                 MESH_MGMT_EXECUTION_STATUS_DISABLED);
    check_equal(memcmp(execution_completion.binding.target_node_id,
                        managed_node_id2, sizeof(managed_node_id2)),
                 0);
    check_equal(disabled_runtime_context2.disabled_response_count, 1u);

cleanup:
    if (runtime2_started) {
        (void)mesh_mgmt_agent_runtime_stop_v1(&runtime2);
    }
    if (runtime2_initialized) {
        mesh_mgmt_agent_runtime_destroy_v1(&runtime2);
    }
    if (management1_started) {
        meshd_management_stop();
    }
    if (mesh2_started) {
        mesh_stop(mesh2);
    }
    if (mesh1_started) {
        mesh_stop(mesh1);
    }
    mesh_destroy(mesh2);
    mesh_destroy(mesh1);
    if (execution_issuer_path) {
        (void)tt_remove_file(execution_issuer_path);
        free(execution_issuer_path);
    }
    if (issuer_path) {
        (void)tt_remove_file(issuer_path);
        free(issuer_path);
    }
    if (certificate_path) {
        (void)tt_remove_file(certificate_path);
        free(certificate_path);
    }
    if (management_key_path) {
        (void)tt_remove_file(management_key_path);
        free(management_key_path);
    }
    if (transport_key_path) {
        (void)tt_remove_file(transport_key_path);
        free(transport_key_path);
    }
    if (epoch_path) {
        char epoch_lock_path[SALTS_FS_MAX_PATH + 6];
        snprintf(epoch_lock_path, sizeof(epoch_lock_path), "%s.lock", epoch_path);
        (void)tt_remove_file(epoch_path);
        (void)tt_remove_file(epoch_lock_path);
        free(epoch_path);
    }
    mesh_mgmt_crypto_wipe(&signer2, sizeof(signer2));
    mesh_mgmt_crypto_wipe(&dispatch2, sizeof(dispatch2));
    mesh_mgmt_crypto_wipe(certificate1, sizeof(certificate1));
    mesh_mgmt_crypto_wipe(certificate2, sizeof(certificate2));
}

#ifndef _WIN32
static void test_posix_sighup_requests_single_status_flush(void) {
    meshd_test_reset_signal_state();

    check(meshd_is_running());
    check_false(meshd_take_status_flush_request());

    meshd_signal_handler(SIGHUP);

    check(meshd_is_running());
    check(meshd_take_status_flush_request());
    check_false(meshd_take_status_flush_request());
    check(meshd_is_running());
}

static void test_posix_shutdown_signal_does_not_request_status_flush(void) {
    meshd_test_reset_signal_state();

    meshd_signal_handler(SIGTERM);

    check_false(meshd_is_running());
    check_false(meshd_take_status_flush_request());
}
#else
static void test_windows_console_shutdown_signal_stops_runtime(void) {
    meshd_test_reset_signal_state();

    check(meshd_console_handler(CTRL_C_EVENT));

    check_false(meshd_is_running());
}

static void test_windows_console_ignores_unhandled_signal(void) {
    meshd_test_reset_signal_state();

    check_false(meshd_console_handler(9999));
    check(meshd_is_running());
}
#endif

static void test_http_request_parser_accepts_fragmented_binary_body(void) {
    static const uint8_t fragment1[] =
        "POST /v1/executions HTTP/1.1\r\nContent-Length: 4\r";
    static const uint8_t fragment2[] = "\nX-Test: yes\r\n\r\n\x00\x01";
    static const uint8_t fragment3[] = {0x02u, 0x03u};
    meshd_mgmt_http_request_t request;

    memset(&request, 0, sizeof(request));
    check_equal(meshd_mgmt_http_request_feed(
                     &request, fragment1, sizeof(fragment1) - 1u),
                 MESHD_MGMT_HTTP_NEED_MORE);
    check_equal(meshd_mgmt_http_request_feed(
                     &request, fragment2, sizeof(fragment2) - 1u),
                 MESHD_MGMT_HTTP_NEED_MORE);
    check_equal(meshd_mgmt_http_request_feed(
                     &request, fragment3, sizeof(fragment3)),
                 MESHD_MGMT_HTTP_COMPLETE);
    check_true(request.headers_complete);
    check_equal(request.content_length, 4u);
    check_equal(request.body_size, 4u);
    check_equal(request.body[0], 0u);
    check_equal(request.body[3], 3u);
}

static void test_http_request_parser_rejects_ambiguous_framing(void) {
    static const uint8_t duplicate_length[] =
        "POST /v1/executions HTTP/1.1\r\n"
        "Content-Length: 1\r\nContent-Length: 1\r\n\r\nx";
    static const uint8_t transfer_encoding[] =
        "POST /v1/executions HTTP/1.1\r\n"
        "Transfer-Encoding: chunked\r\n\r\n";
    static const uint8_t trailing_bytes[] =
        "GET /v1/status HTTP/1.1\r\n\r\nx";
    meshd_mgmt_http_request_t request;

    memset(&request, 0, sizeof(request));
    check_equal(meshd_mgmt_http_request_feed(
                     &request, duplicate_length,
                     sizeof(duplicate_length) - 1u),
                 MESHD_MGMT_HTTP_INVALID);
    memset(&request, 0, sizeof(request));
    check_equal(meshd_mgmt_http_request_feed(
                     &request, transfer_encoding,
                     sizeof(transfer_encoding) - 1u),
                 MESHD_MGMT_HTTP_INVALID);
    memset(&request, 0, sizeof(request));
    check_equal(meshd_mgmt_http_request_feed(
                     &request, trailing_bytes,
                     sizeof(trailing_bytes) - 1u),
                 MESHD_MGMT_HTTP_INVALID);
}

static void test_http_request_parser_enforces_resource_bounds(void) {
    static const uint8_t oversized_body[] =
        "POST /v1/executions HTTP/1.1\r\n"
        "Content-Length: 999999999\r\n\r\n";
    meshd_mgmt_http_request_t request;
    uint8_t header_fill[MESHD_MGMT_HTTP_HEADER_MAX_SIZE + 1u];

    memset(&request, 0, sizeof(request));
    check_equal(meshd_mgmt_http_request_feed(
                     &request, oversized_body,
                     sizeof(oversized_body) - 1u),
                 MESHD_MGMT_HTTP_RESOURCE_EXHAUSTED);

    memset(&request, 0, sizeof(request));
    memset(header_fill, 'a', sizeof(header_fill));
    check_equal(meshd_mgmt_http_request_feed(
                     &request, header_fill, sizeof(header_fill)),
                 MESHD_MGMT_HTTP_RESOURCE_EXHAUSTED);
}

static size_t meshd_test_build_dns_query(uint16_t id,
                                         const char *name,
                                         uint16_t qtype,
                                         uint8_t *out,
                                         size_t out_cap) {
    size_t name_len = 0u;

    if (!name || !out || out_cap < 18u) {
        return 0u;
    }
    memset(out, 0, 12u);
    meshd_dns_write_be16(out + 0u, id);
    meshd_dns_write_be16(out + 2u, 0x0100u); /* RD=1, standard query */
    meshd_dns_write_be16(out + 4u, 1u);      /* QDCOUNT=1 */
    if (meshd_dns_encode_name(name, out + 12u, out_cap - 16u, &name_len) != 0) {
        return 0u;
    }
    meshd_dns_write_be16(out + 12u + name_len, qtype);
    meshd_dns_write_be16(out + 12u + name_len + 2u, 1u); /* IN */
    return 12u + name_len + 4u;
}

static int meshd_test_udp_dns_roundtrip(meshd_magic_dns_server_t *server,
                                        mesh_network_t *mesh,
                                        const uint8_t *query,
                                        size_t query_len,
                                        uint8_t *resp,
                                        size_t resp_cap,
                                        size_t *out_resp_len) {
    meshd_socket_t client;
    struct sockaddr_in dst;
    int got = 0;

    client = (meshd_socket_t)socket(AF_INET, SOCK_DGRAM, 0);
    if (!meshd_socket_is_valid(client)) {
        return -1;
    }
    if (meshd_socket_set_nonblocking(client) != 0) {
        meshd_close_socket(client);
        return -1;
    }
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(server->bind_port);
    if (inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr) != 1) {
        meshd_close_socket(client);
        return -1;
    }
    if (sendto(client, (const char *)query, (int)query_len, 0,
               (const struct sockaddr *)&dst, sizeof(dst)) != (int)query_len) {
        meshd_close_socket(client);
        return -1;
    }
    for (int i = 0; i < 50; i++) {
        int n;
        (void)meshd_magic_dns_poll(server, mesh);
        n = (int)recvfrom(client, (char *)resp, (int)resp_cap, 0, NULL, NULL);
        if (n > 0) {
            *out_resp_len = (size_t)n;
            got = 1;
            break;
        }
        meshd_sleep_ms(2);
    }
    meshd_close_socket(client);
    return got ? 0 : -1;
}

static void test_magic_dns_config_validation(void) {
    mesh_node_config_t cfg;

    mesh_node_config_init(&cfg);
    snprintf(cfg.magic_dns_listen, sizeof(cfg.magic_dns_listen), "127.0.0.1:5353");
    check_equal(0, mesh_node_config_validate(&cfg));

    snprintf(cfg.magic_dns_listen, sizeof(cfg.magic_dns_listen), "not-an-ip:5353");
    check_not_equal(0, mesh_node_config_validate(&cfg));

    snprintf(cfg.magic_dns_listen, sizeof(cfg.magic_dns_listen), "127.0.0.1:99999");
    check_not_equal(0, mesh_node_config_validate(&cfg));

    /* Upstream self-loop and malformed upstream must fail closed. */
    mesh_node_config_init(&cfg);
    snprintf(cfg.magic_dns_listen, sizeof(cfg.magic_dns_listen), "127.0.0.55:53");
    snprintf(cfg.magic_dns_upstream_storage[0], sizeof(cfg.magic_dns_upstream_storage[0]),
             "127.0.0.55:53");
    cfg.magic_dns_upstreams[0] = cfg.magic_dns_upstream_storage[0];
    cfg.magic_dns_upstream_count = 1;
    check_not_equal(0, mesh_node_config_validate(&cfg));

    snprintf(cfg.magic_dns_upstream_storage[0], sizeof(cfg.magic_dns_upstream_storage[0]),
             "8.8.8.8:53");
    check_equal(0, mesh_node_config_validate(&cfg));
}

typedef struct {
    meshd_socket_t fd;
    uint16_t port;
    volatile int stop;
    volatile int queries_seen;
} mock_upstream_dns_t;

static void mock_upstream_dns_thread(void *arg) {
    mock_upstream_dns_t *u = (mock_upstream_dns_t *)arg;
    while (!u->stop) {
        uint8_t req[512];
        uint8_t resp[512];
        struct sockaddr_in from;
#ifdef _WIN32
        int from_len = (int)sizeof(from);
        int n;
#else
        socklen_t from_len = (socklen_t)sizeof(from);
        ssize_t n;
#endif
        memset(&from, 0, sizeof(from));
        n = recvfrom(u->fd, (char *)req, (int)sizeof(req), 0,
                     (struct sockaddr *)&from, &from_len);
        if (n < 12) {
            meshd_sleep_ms(2);
            continue;
        }
        u->queries_seen++;
        /* Echo question and append synthetic A record 93.184.216.34. */
        memcpy(resp, req, (size_t)n);
        meshd_dns_write_be16(resp + 2u, 0x8180u); /* QR=1 RD=1 RA=1 NOERROR */
        meshd_dns_write_be16(resp + 6u, 1u);      /* ANCOUNT=1 */
        {
            size_t pos = (size_t)n;
            if (pos + 16u <= sizeof(resp)) {
                resp[pos++] = 0xc0u;
                resp[pos++] = 0x0cu;
                meshd_dns_write_be16(resp + pos, 1u); pos += 2u;
                meshd_dns_write_be16(resp + pos, 1u); pos += 2u;
                meshd_dns_write_be32(resp + pos, 60u); pos += 4u;
                meshd_dns_write_be16(resp + pos, 4u); pos += 2u;
                resp[pos++] = 93u;
                resp[pos++] = 184u;
                resp[pos++] = 216u;
                resp[pos++] = 34u;
                (void)sendto(u->fd, (const char *)resp, (int)pos, 0,
                             (struct sockaddr *)&from, from_len);
            }
        }
    }
}

static void test_magic_dns_upstream_forwarding_and_private_isolation(void) {
    mesh_config_t mesh_cfg;
    mesh_magic_dns_record_t records[1];
    mesh_network_t *mesh = NULL;
    meshd_magic_dns_server_t server;
    mock_upstream_dns_t mock;
    sync_thread_t mock_thread = NULL;
    struct sockaddr_in addr;
#ifdef _WIN32
    int addr_len = (int)sizeof(addr);
#else
    socklen_t addr_len = (socklen_t)sizeof(addr);
#endif
    char upstream_ep[64];
    const char *upstreams[1];
    uint8_t query[256];
    uint8_t resp[512];
    size_t query_len = 0u;
    size_t resp_len = 0u;

    memset(&mock, 0, sizeof(mock));
    mock.fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    check_true(meshd_socket_is_valid(mock.fd));
    check_equal(0, meshd_socket_set_nonblocking(mock.fd));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    check_equal(0, bind(mock.fd, (struct sockaddr *)&addr, sizeof(addr)));
    check_equal(0, getsockname(mock.fd, (struct sockaddr *)&addr, &addr_len));
    mock.port = ntohs(addr.sin_port);
    check_equal(0, sync_thread_create(&mock_thread, mock_upstream_dns_thread, &mock));

    memset(records, 0, sizeof(records));
    records[0].name = "eu";
    records[0].virtual_ip = "10.42.0.1";
    mesh_config_init(&mesh_cfg);
    mesh_cfg.virtual_ip = "10.42.0.1";
    mesh_cfg.virtual_prefix = 16;
    mesh_cfg.listen_port = 0;
    mesh_cfg.network_id = "magicdns-fwd-test";
    mesh_cfg.magic_dns_domain = "my-photo.xyz";
    mesh_cfg.magic_dns_records = records;
    mesh_cfg.magic_dns_record_count = 1;
    mesh = mesh_create(&mesh_cfg);
    check_not_null(mesh);

    memset(&server, 0, sizeof(server));
    server.socket_fd = MESHD_INVALID_SOCKET;
    server.upstream_fd = MESHD_INVALID_SOCKET;
    check_equal(0, meshd_magic_dns_server_start(&server, "127.0.0.1:0"));
    snprintf(upstream_ep, sizeof(upstream_ep), "127.0.0.1:%u", (unsigned)mock.port);
    upstreams[0] = upstream_ep;
    check_equal(0, meshd_magic_dns_server_configure_upstreams(&server, upstreams, 1u,
                                                              "10.42.0.1", 16u));

    /* 1. Private zone miss MUST NOT leak to upstream. */
    query_len = meshd_test_build_dns_query(0x3001u, "missing.my-photo.xyz", 1u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(3u, meshd_dns_read_be16(resp + 2u) & 0x000fu); /* NXDOMAIN */
    check_equal(0, mock.queries_seen);

    /* 2. Single-label miss & private PTR miss MUST NOT leak to upstream. */
    query_len = meshd_test_build_dns_query(0x3002u, "unknownhost", 1u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(3u, meshd_dns_read_be16(resp + 2u) & 0x000fu);
    query_len = meshd_test_build_dns_query(0x3003u, "99.0.42.10.in-addr.arpa", 12u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(3u, meshd_dns_read_be16(resp + 2u) & 0x000fu);
    check_equal(0, mock.queries_seen);

    /* 3. External domain forwards non-blocking to upstream and preserves TxID. */
    query_len = meshd_test_build_dns_query(0x4567u, "example.com", 1u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(0x4567u, meshd_dns_read_be16(resp + 0u));
    check_equal(0u, meshd_dns_read_be16(resp + 2u) & 0x000fu); /* NOERROR */
    check_equal(1u, meshd_dns_read_be16(resp + 6u));
    check_equal(93u, resp[resp_len - 4u]);
    check_equal(184u, resp[resp_len - 3u]);
    check_equal(216u, resp[resp_len - 2u]);
    check_equal(34u, resp[resp_len - 1u]);
    check_equal(1, mock.queries_seen);
    check_equal(1u, server.forwarded_total);
    check_equal(1u, server.forwarded_hits_total);

    meshd_magic_dns_server_stop(&server);
    mesh_destroy(mesh);
    mock.stop = 1;
    (void)sync_thread_join(&mock_thread);
    sync_thread_destroy(&mock_thread);
    meshd_close_socket(mock.fd);
}

static void test_exit_node_live_switching_preserves_subnet_routes(void) {
    mesh_config_t mesh_cfg;
    mesh_magic_dns_record_t records[3];
    mesh_route_rule_t initial_rules[1];
    mesh_route_rule_info_t info;
    char err[128] = {0};
    char json[1024] = {0};

    memset(records, 0, sizeof(records));
    records[0].name = "eu"; records[0].virtual_ip = "10.42.0.1";
    records[1].name = "bj"; records[1].virtual_ip = "10.42.0.2";
    records[2].name = "sh"; records[2].virtual_ip = "10.42.0.3";
    initial_rules[0].dest_cidr = "198.51.100.0/24";
    initial_rules[0].next_hop_virtual_ip = "10.42.0.3";
    initial_rules[0].flags = MESH_ROUTE_RULE_PINNED;

    mesh_node_config_init(&g_config);
    snprintf(g_config.virtual_ip, sizeof(g_config.virtual_ip), "10.42.0.2");
    g_config.virtual_prefix = 16;

    mesh_config_init(&mesh_cfg);
    mesh_cfg.virtual_ip = "10.42.0.2";
    mesh_cfg.virtual_prefix = 16;
    mesh_cfg.listen_port = 0;
    mesh_cfg.network_id = "exit-switch-test";
    mesh_cfg.magic_dns_domain = "my-photo.xyz";
    mesh_cfg.magic_dns_records = records;
    mesh_cfg.magic_dns_record_count = 3;
    mesh_cfg.route_rules = initial_rules;
    mesh_cfg.route_rule_count = 1;
    g_mesh = mesh_create(&mesh_cfg);
    check_not_null(g_mesh);

    /* Reject self and out-of-network fail-closed. */
    check_not_equal(0, meshd_apply_exit_node("bj.my-photo.xyz", err, sizeof(err)));
    check_not_equal(0, meshd_apply_exit_node("192.0.2.1", err, sizeof(err)));
    check_equal(1, mesh_get_route_rule_count(g_mesh));

    /* Switch exit node to eu.my-photo.xyz -> preserves subnet route + adds 0.0.0.0/0 */
    check_equal(0, meshd_apply_exit_node("eu.my-photo.xyz", err, sizeof(err)));
    check_equal(2, mesh_get_route_rule_count(g_mesh));
    meshd_build_exit_node_json(json, sizeof(json));
    check_true(strstr(json, "\"active_exit_node\":\"10.42.0.1\"") != NULL);
    check_true(strstr(json, "\"active_exit_name\":\"eu.my-photo.xyz\"") != NULL);
    check_true(strstr(json, "198.51.100.0/24") != NULL);

    /* Hot-switch to sh -> replaces 0.0.0.0/0 cleanly. */
    check_equal(0, meshd_apply_exit_node("sh", err, sizeof(err)));
    check_equal(2, mesh_get_route_rule_count(g_mesh));
    meshd_build_exit_node_json(json, sizeof(json));
    check_true(strstr(json, "\"active_exit_node\":\"10.42.0.3\"") != NULL);

    /* Clear exit node -> removes 0.0.0.0/0 while keeping 198.51.100.0/24! */
    check_equal(0, meshd_apply_exit_node(NULL, err, sizeof(err)));
    check_equal(1, mesh_get_route_rule_count(g_mesh));
    check_equal(MESH_OK, mesh_get_route_rule_info(g_mesh, 0, &info));
    check_equal("198.51.100.0/24", info.dest_cidr);
    check_equal("10.42.0.3", info.next_hop_virtual_ip);

    mesh_destroy(g_mesh);
    g_mesh = NULL;
}

static void test_magic_dns_udp_server_resolves_a_aaaa_ptr_and_errors(void) {
    mesh_config_t mesh_cfg;
    mesh_magic_dns_record_t records[2];
    mesh_network_t *mesh = NULL;
    meshd_magic_dns_server_t server;
    uint8_t query[256];
    uint8_t resp[512];
    size_t query_len = 0u;
    size_t resp_len = 0u;

    memset(records, 0, sizeof(records));
    records[0].name = "eu";
    records[0].virtual_ip = "10.42.0.1";
    records[1].name = "bj";
    records[1].virtual_ip = "10.42.0.2";

    mesh_config_init(&mesh_cfg);
    mesh_cfg.virtual_ip = "10.42.0.1";
    mesh_cfg.virtual_prefix = 16;
    mesh_cfg.listen_port = 0;
    mesh_cfg.network_id = "magicdns-test";
    mesh_cfg.magic_dns_domain = "my-photo.xyz";
    mesh_cfg.magic_dns_records = records;
    mesh_cfg.magic_dns_record_count = 2;

    mesh = mesh_create(&mesh_cfg);
    check_not_null(mesh);

    memset(&server, 0, sizeof(server));
    server.socket_fd = MESHD_INVALID_SOCKET;
    check_equal(0, meshd_magic_dns_server_start(&server, "127.0.0.1:0"));
    check_true(server.bind_port > 0u);

    /* 1. A query for FQDN -> 10.42.0.1 */
    query_len = meshd_test_build_dns_query(0x1234u, "eu.my-photo.xyz", 1u,
                                           query, sizeof(query));
    check_true(query_len > 12u);
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(0x1234u, meshd_dns_read_be16(resp + 0u));
    check_equal(0u, meshd_dns_read_be16(resp + 2u) & 0x000fu); /* NOERROR */
    check_equal(1u, meshd_dns_read_be16(resp + 6u));           /* ANCOUNT=1 */
    check_true(resp_len >= query_len + 16u);
    check_equal(10u, resp[resp_len - 4u]);
    check_equal(42u, resp[resp_len - 3u]);
    check_equal(0u, resp[resp_len - 2u]);
    check_equal(1u, resp[resp_len - 1u]);

    /* 2. A query for short hostname -> 10.42.0.2 */
    query_len = meshd_test_build_dns_query(0x1235u, "bj", 1u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(0u, meshd_dns_read_be16(resp + 2u) & 0x000fu);
    check_equal(1u, meshd_dns_read_be16(resp + 6u));
    check_equal(10u, resp[resp_len - 4u]);
    check_equal(42u, resp[resp_len - 3u]);
    check_equal(0u, resp[resp_len - 2u]);
    check_equal(2u, resp[resp_len - 1u]);

    /* 3. AAAA query for known IPv4 host -> NOERROR with ANCOUNT=0 */
    query_len = meshd_test_build_dns_query(0x1236u, "eu.my-photo.xyz", 28u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(0u, meshd_dns_read_be16(resp + 2u) & 0x000fu);
    check_equal(0u, meshd_dns_read_be16(resp + 6u));

    /* 4. PTR reverse lookup -> bj.my-photo.xyz */
    query_len = meshd_test_build_dns_query(0x1237u, "2.0.42.10.in-addr.arpa",
                                           12u, query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(0u, meshd_dns_read_be16(resp + 2u) & 0x000fu);
    check_equal(1u, meshd_dns_read_be16(resp + 6u));
    {
        char ptr_name[128] = {0};
        size_t next_off = 0u;
        check_equal(0, meshd_dns_decode_qname(resp, resp_len, query_len + 12u,
                                              ptr_name, sizeof(ptr_name),
                                              &next_off));
        check_equal("bj.my-photo.xyz", ptr_name);
    }

    /* 5. Unknown name -> NXDOMAIN (RCODE=3) */
    query_len = meshd_test_build_dns_query(0x1238u, "missing.my-photo.xyz", 1u,
                                           query, sizeof(query));
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, query_len,
                                                resp, sizeof(resp), &resp_len));
    check_equal(3u, meshd_dns_read_be16(resp + 2u) & 0x000fu);
    check_equal(0u, meshd_dns_read_be16(resp + 6u));

    /* 6. Malformed question (compression pointer in question) -> FORMERR (1) */
    memset(query, 0, 18u);
    meshd_dns_write_be16(query + 0u, 0x1239u);
    meshd_dns_write_be16(query + 2u, 0x0100u);
    meshd_dns_write_be16(query + 4u, 1u);
    query[12] = 0xc0u;
    query[13] = 0x0cu;
    check_equal(0, meshd_test_udp_dns_roundtrip(&server, mesh, query, 18u,
                                                resp, sizeof(resp), &resp_len));
    check_equal(1u, meshd_dns_read_be16(resp + 2u) & 0x000fu);

    check_equal(6u, server.queries_total);
    check_equal(4u, server.hits_total);
    check_equal(1u, server.nxdomain_total);
    check_equal(1u, server.errors_total);

    meshd_magic_dns_server_stop(&server);
    mesh_destroy(mesh);
}

static void test_magic_dns_zone_file_and_live_reload(void) {
    char zone_path[260];
    char cfg_path[260];
    mesh_dns_zone_config_t zone;
    mesh_dns_zone_config_t loaded;
    mesh_node_config_t node_cfg;
    mesh_config_t mcfg;
    meshd_task_model_t task;
    char resolved[160] = {0};
    char err_buf[160] = {0};
    char dns_json[2048] = {0};
    FILE *fp = NULL;

#ifdef _WIN32
    {
        const char *tmp = getenv("TEMP");
        if (!tmp || !tmp[0]) tmp = ".";
        snprintf(zone_path, sizeof(zone_path), "%s\\meshd-magic-dns-zone-test.yaml", tmp);
        snprintf(cfg_path, sizeof(cfg_path), "%s\\meshd-magic-dns-node-test.yaml", tmp);
    }
#else
    snprintf(zone_path, sizeof(zone_path), "/tmp/meshd-magic-dns-zone-test.yaml");
    snprintf(cfg_path, sizeof(cfg_path), "/tmp/meshd-magic-dns-node-test.yaml");
#endif

    /* 1. Task boundary: /v1/dns is data-plane read, /v1/dns/reload is node_control mutating */
    meshd_classify_mgmt_task("GET", "/v1/dns", &task);
    check_equal(task.type, "mesh.dns.query");
    check_equal(task.layer, "mesh_data_plane");
    check_equal(task.impact, "read");
    check_equal(0, task.requires_token);

    meshd_classify_mgmt_task("POST", "/v1/dns/reload", &task);
    check_equal(task.type, "node.dns.reload");
    check_equal(task.layer, "node_control");
    check_equal(task.impact, "mutating");
    check_equal(1, task.requires_token);

    /* 2. Zone file save/load/add/remove/resolve/reverse */
    mesh_dns_zone_config_init(&zone);
    snprintf(zone.domain, sizeof(zone.domain), "my-photo.xyz");
    check_equal(0, mesh_dns_zone_config_set_record(&zone, "eu", "10.42.0.1"));
    check_equal(0, mesh_dns_zone_config_set_record(&zone, "bj", "10.42.0.2"));
    check_equal(0, mesh_dns_zone_config_save(&zone, zone_path));

    mesh_dns_zone_config_init(&loaded);
    check_equal(0, mesh_dns_zone_config_load(&loaded, zone_path));
    check_equal("my-photo.xyz", loaded.domain);
    check_equal(2, loaded.record_count);
    check_equal(0, mesh_dns_zone_config_resolve(&loaded, "eu.my-photo.xyz", resolved, sizeof(resolved)));
    check_equal("10.42.0.1", resolved);
    check_equal(0, mesh_dns_zone_config_reverse(&loaded, "10.42.0.2", resolved, sizeof(resolved)));
    check_equal("bj.my-photo.xyz", resolved);

    /* 3. mesh.yaml references magic_dns_file and merges inline overrides */
    fp = fopen(cfg_path, "wb");
    check_not_null(fp);
    fprintf(fp,
            "node_name: eu\n"
            "network_id: test-mesh\n"
            "virtual_ip: 10.42.0.1\n"
            "virtual_prefix: 16\n"
            "listen_port: 22993\n"
            "magic_dns_listen: 127.0.0.1:5353\n"
            "magic_dns_file: %s\n"
            "magic_dns_names:\n"
            "  - sh=10.42.0.3\n",
            zone_path);
    fclose(fp);

    mesh_node_config_init(&node_cfg);
    check_equal(0, mesh_node_config_load(&node_cfg, cfg_path));
    check_equal(0, mesh_node_config_validate(&node_cfg));
    check_equal("my-photo.xyz", node_cfg.magic_dns_domain);
    check_equal(3, node_cfg.magic_dns_record_count);

    /* 4. Live reload on running meshd runtime */
    mesh_config_init(&mcfg);
    mcfg.virtual_ip = "10.42.0.1";
    mcfg.virtual_prefix = 16;
    mcfg.listen_port = 0;
    mcfg.magic_dns_domain = node_cfg.magic_dns_domain;
    mcfg.magic_dns_records = node_cfg.magic_dns_records;
    mcfg.magic_dns_record_count = node_cfg.magic_dns_record_count;
    g_mesh = mesh_create(&mcfg);
    check_not_null(g_mesh);
    g_config = node_cfg;
    check_equal(0, meshd_dns_service_start("dns-token"));
    check_not_null(g_dns_service);
    check_equal(MESH_NODE_DNS_ROLE_PRIMARY, mesh_dns_service_role(g_dns_service));

    /* Mutate zone file to add api=10.42.0.9 and remove bj */
    check_equal(0, mesh_dns_zone_config_set_record(&loaded, "api", "10.42.0.9"));
    check_equal(0, mesh_dns_zone_config_remove_record(&loaded, "bj"));
    check_equal(0, mesh_dns_zone_config_save(&loaded, zone_path));

    check_equal(0, meshd_reload_magic_dns(err_buf, sizeof(err_buf)));
    check_equal(MESH_OK, mesh_resolve_magic_dns(g_mesh, "api.my-photo.xyz", resolved, sizeof(resolved)));
    check_equal("10.42.0.9", resolved);
    check_equal(MESH_ERR_NOT_FOUND, mesh_resolve_magic_dns(g_mesh, "bj", resolved, sizeof(resolved)));

    meshd_build_magic_dns_json(dns_json, sizeof(dns_json));
    check_true(strstr(dns_json, "\"api.my-photo.xyz\"") != NULL);
    check_true(strstr(dns_json, "\"10.42.0.9\"") != NULL);
    check_true(strstr(dns_json, "\"role\":\"primary\",\"serial\":2") != NULL);

    /* Fail-closed reload with out-of-prefix IP keeps live api record intact */
    check_equal(0, mesh_dns_zone_config_set_record(&loaded, "bad", "192.0.2.55"));
    check_equal(0, mesh_dns_zone_config_save(&loaded, zone_path));
    check_equal(-1, meshd_reload_magic_dns(err_buf, sizeof(err_buf)));
    check_equal(MESH_OK, mesh_resolve_magic_dns(g_mesh, "api", resolved, sizeof(resolved)));
    check_equal("10.42.0.9", resolved);

    meshd_dns_service_stop();
    mesh_destroy(g_mesh);
    g_mesh = NULL;
    mesh_node_config_init(&g_config);
    remove(zone_path);
    remove(cfg_path);
}

static int meshd_test_tcp_connect(uint16_t port, meshd_socket_t *out) {
    struct sockaddr_in dst;
    meshd_socket_t sock = (meshd_socket_t)socket(AF_INET, SOCK_STREAM, 0);
    if (!meshd_socket_is_valid(sock)) {
        return -1;
    }
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    (void)inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
    if (connect(sock, (const struct sockaddr *)&dst, sizeof(dst)) != 0) {
        meshd_close_socket(sock);
        return -1;
    }
    *out = sock;
    return 0;
}

/* Drive the owner loop until the client receives a full response. */
static int meshd_test_rpc_wait_response(meshd_mgmt_server_t *server, meshd_socket_t client,
                                        char *out, size_t cap) {
    size_t got = 0u;
    (void)meshd_socket_set_nonblocking(client);
    for (int i = 0; i < 400; i++) {
        int n;
        (void)meshd_mgmt_accept_and_serve(server);
        n = (int)recv(client, out + got, (int)(cap - 1u - got), 0);
        if (n > 0) {
            got += (size_t)n;
            out[got] = '\0';
            if (strstr(out, "\r\n\r\n") && got + 1u >= cap) break;
            continue;
        }
        if (n == 0 && got > 0u) break; /* server closed after the response */
        meshd_sleep_ms(5);
    }
    out[got] = '\0';
    return got > 0u ? 0 : -1;
}

static void test_rpc_slow_client_does_not_block_owner_loop(void) {
    static const char head[] = "GET /v1/task-model HTTP/1.1\r\n";
    static const char tail[] = "Host: 127.0.0.1\r\n\r\n";
    static const char full[] = "GET /v1/task-model HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    meshd_mgmt_server_t server;
    meshd_socket_t slow = MESHD_INVALID_SOCKET;
    meshd_socket_t fast = MESHD_INVALID_SOCKET;
    char response[8192];
    uint64_t started;
    uint16_t port = 29193;

    memset(&server, 0, sizeof(server));
    check_equal(0, meshd_mgmt_server_start(&server, "127.0.0.1:29193", NULL, NULL, "10.42.0.9"));
    check_equal(0, meshd_test_tcp_connect(port, &slow));
    check_true(send(slow, head, (int)strlen(head), 0) == (int)strlen(head));

    /* Partial request: one loop iteration must return immediately. */
    started = monotonic_ms();
    (void)meshd_mgmt_accept_and_serve(&server);
    check_true(monotonic_ms() - started < 200u);

    /* A second client is fully served while the first is still partial. */
    check_equal(0, meshd_test_tcp_connect(port, &fast));
    check_true(send(fast, full, (int)strlen(full), 0) == (int)strlen(full));
    check_equal(0, meshd_test_rpc_wait_response(&server, fast, response, sizeof(response)));
    check_contains(response, "HTTP/1.1 200");
    check_contains(response, "node.dns.reload");
    meshd_close_socket(fast);

    /* The slow client finishes after the old 1 s window and still succeeds. */
    meshd_sleep_ms(1500);
    (void)meshd_mgmt_accept_and_serve(&server);
    check_true(send(slow, tail, (int)strlen(tail), 0) == (int)strlen(tail));
    check_equal(0, meshd_test_rpc_wait_response(&server, slow, response, sizeof(response)));
    check_contains(response, "HTTP/1.1 200");
    meshd_close_socket(slow);
    meshd_mgmt_server_stop(&server);
}

static void test_magic_dns_sync_config_validation(void) {
    mesh_node_config_t cfg;

    mesh_node_config_init(&cfg);
    check_equal(MESH_NODE_DNS_SYNC_INTERVAL_DEFAULT_MS, cfg.magic_dns_sync_interval_ms);
    cfg.magic_dns_role = MESH_NODE_DNS_ROLE_SECONDARY;
    check_not_equal(0, mesh_node_config_validate(&cfg)); /* no primaries */
    snprintf(cfg.magic_dns_primary_storage[0], sizeof(cfg.magic_dns_primary_storage[0]),
             "eu.my-photo.xyz:18446");
    cfg.magic_dns_primaries[0] = cfg.magic_dns_primary_storage[0];
    cfg.magic_dns_primary_count = 1;
    check_not_equal(0, mesh_node_config_validate(&cfg)); /* no cache file */
    snprintf(cfg.magic_dns_file, sizeof(cfg.magic_dns_file), "mesh-dns.yaml");
    check_equal(0, mesh_node_config_validate(&cfg));
    cfg.magic_dns_role = MESH_NODE_DNS_ROLE_PRIMARY;
    check_not_equal(0, mesh_node_config_validate(&cfg)); /* primaries on a primary */
}

static void test_dashboard_ui_services_policy_and_cluster_overview(void) {
    meshd_mgmt_server_t server;
    meshd_socket_t cli = MESHD_INVALID_SOCKET;
    char resp[32768];
    uint16_t port = 29195;

    mesh_node_config_init(&g_config);
    snprintf(g_config.node_name, sizeof(g_config.node_name), "eu-dash");
    snprintf(g_config.network_id, sizeof(g_config.network_id), "dash-net");
    snprintf(g_config.virtual_ip, sizeof(g_config.virtual_ip), "10.42.0.1");
    snprintf(g_config.magic_dns_domain, sizeof(g_config.magic_dns_domain), "my-photo.xyz");
    snprintf(g_config.packet_policy_src_storage[0], sizeof(g_config.packet_policy_src_storage[0]), "10.42.0.0/16");
    snprintf(g_config.packet_policy_dst_storage[0], sizeof(g_config.packet_policy_dst_storage[0]), "10.42.0.2/32");
    g_config.packet_policy_rules[0].src_cidr = g_config.packet_policy_src_storage[0];
    g_config.packet_policy_rules[0].dst_cidr = g_config.packet_policy_dst_storage[0];
    g_config.packet_policy_rules[0].ip_proto = 6u;
    g_config.packet_policy_rules[0].dst_port_start = 443u;
    g_config.packet_policy_rules[0].dst_port_end = 443u;
    g_config.packet_policy_rules[0].directions = MESH_PACKET_POLICY_OUT;
    g_config.packet_policy_rules[0].allow = 1;
    g_config.packet_policy_rule_count = 1;
    memset(g_dashboard_services, 0, sizeof(g_dashboard_services));

    memset(&server, 0, sizeof(server));
    check_equal(0, meshd_mgmt_server_start(&server, "127.0.0.1:29195", "dash-tok", NULL, "10.42.0.1"));

    /* 1. GET /ui is public HTML shell with zero external CDN dependencies */
    {
        const char *req = "GET /ui HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        check_equal(0, meshd_test_tcp_connect(port, &cli));
        check_true(send(cli, req, (int)strlen(req), 0) == (int)strlen(req));
        check_equal(0, meshd_test_rpc_wait_response(&server, cli, resp, sizeof(resp)));
        check_contains(resp, "HTTP/1.1 200 OK");
        check_contains(resp, "text/html");
        check_contains(resp, "TurboP2P Mesh Control Panel");
        check_contains(resp, "/v1/cluster/overview");
        check_true(strstr(resp, "cdn.jsdelivr.net") == NULL);
        meshd_close_socket(cli);
    }

    /* 2. POST /v1/services without token is rejected (401) */
    {
        const char *body = "{\"id\":\"svc-1\",\"kind\":\"serve\",\"name\":\"app\"}";
        char req[512];
        snprintf(req, sizeof(req),
                 "POST /v1/services HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 strlen(body), body);
        check_equal(0, meshd_test_tcp_connect(port, &cli));
        check_true(send(cli, req, (int)strlen(req), 0) == (int)strlen(req));
        check_equal(0, meshd_test_rpc_wait_response(&server, cli, resp, sizeof(resp)));
        check_contains(resp, "HTTP/1.1 401");
        meshd_close_socket(cli);
    }

    /* 3. POST /v1/services with valid token registers a live TLS service */
    {
        const char *body =
            "{\"id\":\"serve-app-8443\",\"kind\":\"serve\",\"name\":\"app\","
            "\"fqdn\":\"app.my-photo.xyz\",\"node_name\":\"bj\",\"virtual_ip\":\"10.42.0.2\","
            "\"port\":8443,\"protocol\":\"https\",\"tls_enabled\":true,"
            "\"tls_cert_serial\":7,\"summary\":\"upstream=127.0.0.1:9000\"}";
        char req[1024];
        snprintf(req, sizeof(req),
                 "POST /v1/services HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Meshd-Token: dash-tok\r\n"
                 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 strlen(body), body);
        check_equal(0, meshd_test_tcp_connect(port, &cli));
        check_true(send(cli, req, (int)strlen(req), 0) == (int)strlen(req));
        check_equal(0, meshd_test_rpc_wait_response(&server, cli, resp, sizeof(resp)));
        check_contains(resp, "HTTP/1.1 200 OK");
        check_contains(resp, "\"id\":\"serve-app-8443\"");
        check_contains(resp, "\"tls_cert_serial\":7");
        meshd_close_socket(cli);
    }

    /* 4. GET /v1/cluster/overview aggregates status, dns, exit_node, ca, policy, and services */
    {
        const char *req =
            "GET /v1/cluster/overview HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            "X-Meshd-Token: dash-tok\r\nConnection: close\r\n\r\n";
        check_equal(0, meshd_test_tcp_connect(port, &cli));
        check_true(send(cli, req, (int)strlen(req), 0) == (int)strlen(req));
        check_equal(0, meshd_test_rpc_wait_response(&server, cli, resp, sizeof(resp)));
        check_contains(resp, "HTTP/1.1 200 OK");
        check_contains(resp, "\"status\":");
        check_contains(resp, "\"dns\":");
        check_contains(resp, "\"exit_node\":");
        check_contains(resp, "\"ca\":");
        check_contains(resp, "\"policy\":");
        check_contains(resp, "\"packet_policy\":[{\"action\":\"allow\"");
        check_contains(resp, "\"dport\":\"443\"");
        check_contains(resp, "\"services\":[{\"id\":\"serve-app-8443\"");
        meshd_close_socket(cli);
    }

    /* 5. DELETE /v1/services/serve-app-8443 removes it cleanly */
    {
        const char *req =
            "DELETE /v1/services/serve-app-8443 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            "X-Meshd-Token: dash-tok\r\nConnection: close\r\n\r\n";
        check_equal(0, meshd_test_tcp_connect(port, &cli));
        check_true(send(cli, req, (int)strlen(req), 0) == (int)strlen(req));
        check_equal(0, meshd_test_rpc_wait_response(&server, cli, resp, sizeof(resp)));
        check_contains(resp, "HTTP/1.1 200 OK");
        check_contains(resp, "[]");
        meshd_close_socket(cli);
    }

    meshd_mgmt_server_stop(&server);
}

spec("meshd runtime") {
    describe("RPC control boundary") {
        it("separates data-plane reads from node-control mutations") {
            test_task_model_separates_data_plane_and_node_control();
        }

        it("fails closed for unknown tasks") {
            test_unknown_task_fails_closed();
        }

        it("serves an HTMX UI over authoritative virtual RPC only") {
            test_rpc_ui_is_static_htmx_over_authoritative_virtual_rpc();
        }

        it("preserves the task response contract") {
            test_task_response_preserves_the_control_contract();
        }

        it("rejects truncated task JSON") {
            test_task_response_rejects_truncated_json();
        }

        it("accepts unambiguous IPv4 listen endpoints") {
            test_rpc_listen_parser_accepts_unambiguous_ipv4_endpoints();
        }

        it("rejects ambiguous RPC listen endpoints") {
            test_rpc_listen_parser_rejects_ambiguous_endpoints();
        }

        it("builds the RPC service endpoint from the virtual address") {
            test_rpc_service_endpoint_uses_only_the_virtual_address();
        }

        it("publishes the virtual RPC service instead of the internal bind") {
            test_status_publishes_rpc_service_not_internal_bind();
        }

        it("exports bounded security status without secret material") {
            test_status_exports_bounded_security_without_secret_material();
        }

        it("resolves only injected verified virtual RPC services") {
            test_node_resolve_exposes_only_verified_virtual_service();
        }

        it("fails closed when the verified service resolver is unavailable") {
            test_node_resolve_fails_closed_without_verified_resolver();
        }

        it("accepts tokens only from one exact HTTP header") {
            test_rpc_token_accepts_only_an_exact_header();
        }

        it("allows missing tokens only when RPC authentication is unconfigured") {
            test_rpc_token_is_optional_only_when_unconfigured();
        }

        it("assembles fragmented HTTP headers and binary bodies") {
            test_http_request_parser_accepts_fragmented_binary_body();
        }

        it("rejects duplicate length, transfer encoding, and trailing bytes") {
            test_http_request_parser_rejects_ambiguous_framing();
        }

        it("enforces bounded HTTP header and body sizes") {
            test_http_request_parser_enforces_resource_bounds();
        }

        it("requires complete management enrollment material") {
            test_management_config_requires_complete_enrollment_material();
        }

        it("does not allow an execution issuer without management enrollment") {
            test_execution_issuer_requires_management_enrollment();
        }

        it("keeps Network control default-off and validates it fail-fast") {
            test_network_control_config_is_default_off_and_fail_fast();
        }

        it("rejects corrupt persistent management epoch state") {
            test_management_epoch_state_rejects_corrupt_data();
        }

        it("excludes a second process from the management epoch state") {
            test_management_epoch_state_excludes_a_second_process();
        }

        it("decodes management identities with exact hex length and alphabet") {
            test_management_hex_decoder_is_exact();
        }

        it("resolves a signed service and completes disabled execution over RPC") {
            test_production_management_loader_resolves_remote_signed_service();
        }
    }

    describe("embedded MagicDNS UDP responder") {
        it("validates magic_dns_listen endpoints fail-fast") {
            test_magic_dns_config_validation();
        }

        it("serves A, AAAA, PTR, NXDOMAIN, and FORMERR over UDP") {
            test_magic_dns_udp_server_resolves_a_aaaa_ptr_and_errors();
        }

        it("loads shared magic_dns_file zone configs and hot-reloads fail-closed") {
            test_magic_dns_zone_file_and_live_reload();
        }

        it("validates primary/secondary sync configuration fail-fast") {
            test_magic_dns_sync_config_validation();
        }

        it("forwards external domains non-blocking while isolating the private zone") {
            test_magic_dns_upstream_forwarding_and_private_isolation();
        }

        it("hot-switches L3 exit nodes via MagicDNS while preserving subnet routes") {
            test_exit_node_live_switching_preserves_subnet_routes();
        }

        it("serves unified Web Dashboard, service registry, policy, and cluster overview") {
            test_dashboard_ui_services_policy_and_cluster_overview();
        }
    }

    describe("non-blocking RPC ingress") {
        it("serves other clients while a slow client trickles its request") {
            test_rpc_slow_client_does_not_block_owner_loop();
        }
    }

    describe("signal handling") {
#ifndef _WIN32
        it("turns SIGHUP into one status flush request without stopping") {
            test_posix_sighup_requests_single_status_flush();
        }

        it("turns shutdown signals into runtime stop without status flush request") {
            test_posix_shutdown_signal_does_not_request_status_flush();
        }
#else
        it("turns console shutdown signals into runtime stop") {
            test_windows_console_shutdown_signal_stops_runtime();
        }

        it("ignores unrelated console signals") {
            test_windows_console_ignores_unhandled_signal();
        }
#endif
    }
}
