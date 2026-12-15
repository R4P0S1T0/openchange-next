/* oc_emsmdb C API with the real ROP execution core from liboc_emsmdb.
 * emsmdbp_init is substituted only where a session is needed without SamDB. */
#include "mapiproxy/servers/default/emsmdb/oc_emsmdb.c"
/* Its static FastTransfer writers, to export one message without a whole ICS session. */
#include "mapiproxy/servers/default/emsmdb/oxcfxics.c"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "oc_emsmdb check failed at %d: %s\n", __LINE__, #c); \
    return 1; \
} } while (0)

static bool fake_init;
static unsigned created, destroyed;

static int fake_destructor(struct emsmdbp_context *ctx) { destroyed++; return 0; }
struct emsmdbp_context *__real_emsmdbp_init(struct loadparm_context *, const char *, void *);
struct emsmdbp_context *__wrap_emsmdbp_init(struct loadparm_context *, const char *, void *);
struct emsmdbp_context *__wrap_emsmdbp_init(struct loadparm_context *lp, const char *user, void *db)
{
    struct emsmdbp_context *ctx;
    if (!fake_init) return __real_emsmdbp_init(lp, user, db);
    ctx = talloc_zero(NULL, struct emsmdbp_context);
    if (ctx == NULL) return NULL;
    /* No notification context: notification delivery reports nothing pending. */
    ctx->mstore_ctx = talloc_zero(ctx, struct mapistore_context);
    if (ctx->mstore_ctx == NULL) { talloc_free(ctx); return NULL; }
    created++; talloc_set_destructor(ctx, fake_destructor);
    return ctx;
}

/* One GetStatus ROP on one handle; its reply frame is 20 bytes. */
static DATA_BLOB get_status_request(TALLOC_CTX *mem_ctx)
{
    struct mapi_request request = { .length = 5, .mapi_len = 9 };
    struct RPC_HEADER_EXT header = { .Flags = RHEF_Last, .Size = 9, .SizeActual = 9 };
    struct ndr_push *wire = ndr_push_init_ctx(mem_ctx);
    request.handles = talloc_array(mem_ctx, uint32_t, 1);
    request.mapi_req = talloc_zero_array(mem_ctx, struct EcDoRpc_MAPI_REQ, 2);
    if (wire == NULL || request.handles == NULL || request.mapi_req == NULL) return data_blob_null;
    request.handles[0] = 42; request.mapi_req[0].opnum = op_MAPI_GetStatus;
    if (ndr_push_RPC_HEADER_EXT(wire, NDR_SCALARS, &header) != NDR_ERR_SUCCESS ||
        ndr_push_mapi_request(wire, NDR_SCALARS, &request) != NDR_ERR_SUCCESS) return data_blob_null;
    return ndr_push_blob(wire);
}

static bool untouched(const uint8_t *p, size_t from, size_t to)
{
    for (; from < to; from++) if (p[from] != 0xEE) return false;
    return true;
}

/* Connection strings carry passwords: openchangedb must never log them, whatever the outcome. */
static int test_openchangedb_url_not_logged(void)
{
    const char *urls[] = { "mysql://u:s3cret-marker@127.0.0.1:1/db", "bogus://u:s3cret-marker@host/db" };
    char path[] = "/tmp/oc-emsmdb-log-XXXXXX", buf[8192];
    int fd = mkstemp(path), saved_err = dup(2), saved_out = dup(1);
    size_t i, n;
    FILE *f;
    CHECK(fd >= 0 && saved_err >= 0 && saved_out >= 0);
    for (i = 0; i < 2; i++) {
        TALLOC_CTX *mem = talloc_new(NULL);
        struct loadparm_context *lp = loadparm_init(mem);
        struct openchangedb_context *db = NULL;
        CHECK(mem && lp && lpcfg_set_cmdline(lp, "mapiproxy:openchangedb", urls[i]));
        fflush(stdout); fflush(stderr);
        dup2(fd, 2); dup2(fd, 1);
        (void)openchangedb_initialize(mem, lp, &db);
        fflush(stdout); fflush(stderr);
        dup2(saved_err, 2); dup2(saved_out, 1);
        talloc_free(mem);
    }
    f = fopen(path, "r");
    CHECK(f != NULL);
    n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = '\0';
    fclose(f); unlink(path); close(fd); close(saved_err); close(saved_out);
    CHECK(strstr(buf, "s3cret-marker") == NULL);
    return 0;
}

static int test_disconnect_null(void) { oc_emsmdb_disconnect(NULL); return 0; }

static int test_execute_null_session(void)
{
    uint8_t in[16] = {0}, out[16];
    size_t len = 99;
    CHECK(oc_emsmdb_execute(NULL, 0, in, sizeof in, out, sizeof out, &len) == ecRpcFailed && len == 0);
    return 0;
}

static int test_connect_without_samdb(const char *conf)
{
    oc_emsmdb_session *session = (oc_emsmdb_session *)&session;
    const char *name = NULL, *prefix = NULL;
    size_t blocks;
    CHECK(oc_emsmdb_connect("user", "pw", "/o=example.invalid/cn=user", 0, 1252, 1033, 1033,
        &session, &name, &prefix) == MAPI_E_NOT_INITIALIZED && session == NULL);
    CHECK(oc_emsmdb_init(conf) == MAPI_E_SUCCESS && oc_root != NULL);
    CHECK(oc_emsmdb_init(conf) == MAPI_E_SUCCESS);
    session = (oc_emsmdb_session *)&session;
    CHECK(oc_emsmdb_connect("user", "pw", "", 0, 1252, 1033, 1033, &session, &name, &prefix) == MAPI_E_NO_ACCESS &&
        session == NULL);
    /* The first SamDB attempt may cache Samba module state; the second must not grow anything. */
    CHECK(oc_emsmdb_connect("user", "pw", "/o=example.invalid/cn=user", 0, 1252, 1033, 1033,
        &session, &name, &prefix) != MAPI_E_SUCCESS);
    blocks = talloc_total_blocks(NULL);
    session = (oc_emsmdb_session *)&session;
    CHECK(oc_emsmdb_connect("user", "pw", "/o=example.invalid/cn=user", 0, 1252, 1033, 1033,
        &session, &name, &prefix) == MAPI_E_LOGON_FAILED && created == 0);
    CHECK(session == NULL && name && name[0] == '\0' && prefix && prefix[0] == '\0');
    CHECK(talloc_total_blocks(NULL) == blocks);
    return 0;
}

#define ORG_OU "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn="
#define USER_LDIF(mail, nick, control) \
    "dn: CN=" mail ",CN=Users,DC=openchange\nobjectClass: user\nsAMAccountName: " mail "\nmail: " mail \
    "\ndisplayName: Name " nick "\nmailNickname: " nick "\nlegacyExchangeDN: " ORG_OU nick \
    "\nmsExchUserAccountControl: " control "\n\n"

#define ORG_DN "CN=First Organization,CN=Microsoft Exchange,CN=Services,CN=Configuration,DC=openchange"
#define TEMPLATES "CN=Address-Templates,CN=Addressing," ORG_DN

/* Mirrors what openchange_directory_sync writes (python/openchange/directory.py). */
static const char directory_ldif[] =
    "dn: @ATTRIBUTES\nlegacyExchangeDN: CASE_INSENSITIVE\nsAMAccountName: CASE_INSENSITIVE\n"
    "mail: CASE_INSENSITIVE\nmailNickname: CASE_INSENSITIVE\ncn: CASE_INSENSITIVE\n\n"
    "dn: @ROOTDSE\ndefaultNamingContext: DC=openchange\nconfigurationNamingContext: CN=Configuration,DC=openchange\n\n"
    USER_LDIF("alice@example.invalid", "alice-0001", "0")
    USER_LDIF("bob@example.invalid", "bob-0002", "0")
    USER_LDIF("carol@example.invalid", "carol-0003", "2")
    USER_LDIF("a*b@example.invalid", "a_b-0004", "0")
    USER_LDIF("ab@example.invalid", "ab-0005", "0")
    "dn: " ORG_DN "\nobjectClass: msExchOrganizationContainer\ncn: First Organization\n\n"
    "dn: CN=Addressing," ORG_DN "\nobjectClass: container\n\n"
    "dn: " TEMPLATES "\nobjectClass: container\nmsExchTemplateRDNs: 409\nmsExchTemplateRDNs: 416\n\n"
    "dn: CN=409," TEMPLATES "\nobjectClass: container\ncn: 409\nmsExchTemplateRDNs: EX\nmsExchTemplateRDNs: SMTP\n\n"
    "dn: CN=416," TEMPLATES "\nobjectClass: container\ncn: 416\nmsExchTemplateRDNs: EX\nmsExchTemplateRDNs: SMTP\n\n";

static int seed_directory(const char *conf)
{
    TALLOC_CTX *mem = talloc_new(NULL);
    struct loadparm_context *lp = loadparm_init(mem);
    struct ldb_context *ldb;
    struct ldb_ldif *ldif;
    const char *text = directory_ldif, *url;
    CHECK(mem && lp && lpcfg_load(lp, conf));
    url = lpcfg_parm_string(lp, NULL, "mapiproxy", "directory_url");
    ldb = ldb_init(mem, NULL);
    CHECK(url && ldb && ldb_connect(ldb, url, 0, NULL) == LDB_SUCCESS);
    while ((ldif = ldb_ldif_read_string(ldb, &text)) != NULL) {
        CHECK(ldb_add(ldb, ldif->msg) == LDB_SUCCESS);
        ldb_ldif_read_free(ldb, ldif);
    }
    talloc_free(mem);
    return 0;
}

/* mapiproxy:directory_url names a plain LDB; it is opened without Samba's SamDB modules. */
static int test_directory_ldb_opens(const char *conf)
{
    TALLOC_CTX *mem = talloc_new(NULL);
    struct loadparm_context *lp = loadparm_init(mem);
    struct ldb_result *res;
    struct emsmdbp_context *ctx;
    CHECK(mem && lp && lpcfg_load(lp, conf) && seed_directory(conf) == 0);
    ctx = __real_emsmdbp_init(lp, "alice@example.invalid", oc_db_ctx);
    CHECK(ctx != NULL);
    CHECK(ldb_get_default_basedn(ctx->samdb_ctx) && ldb_get_config_basedn(ctx->samdb_ctx));
    CHECK(strcmp(ldb_dn_get_linearized(ldb_get_default_basedn(ctx->samdb_ctx)), "DC=openchange") == 0);
    CHECK(strcmp(ldb_dn_get_linearized(ldb_get_config_basedn(ctx->samdb_ctx)), "CN=Configuration,DC=openchange") == 0);
    CHECK(ldb_search(ctx->samdb_ctx, mem, &res, ldb_get_default_basedn(ctx->samdb_ctx), LDB_SCOPE_SUBTREE,
        NULL, "sAMAccountName=alice@example.invalid") == LDB_SUCCESS && res->count == 1);
    talloc_free(ctx);
    talloc_free(mem);
    return 0;
}

static uint32_t connect_as(const char *user, const char *dn, oc_emsmdb_session **session,
                           const char **name, const char **prefix)
{
    *session = (oc_emsmdb_session *)session;
    return oc_emsmdb_connect(user, "pw", dn, 0, 1252, 1033, 1033, session, name, prefix);
}

static int test_connect_success(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(session != NULL && strcmp(name, "Name alice-0001") == 0);
    CHECK(strcmp(prefix, "/O=FIRST ORGANIZATION/OU=EXCHANGE ADMINISTRATIVE GROUP (FYDIBOHF23SPDLT)/CN=RECIPIENTS/CN=") == 0);
    CHECK(session->ctx && strcmp(session->ctx->username, "alice@example.invalid") == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_connect_dn_case_insensitive(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    CHECK(connect_as("alice@example.invalid",
        "/O=FIRST ORGANIZATION/OU=EXCHANGE ADMINISTRATIVE GROUP (FYDIBOHF23SPDLT)/CN=RECIPIENTS/CN=ALICE-0001",
        &session, &name, &prefix) == MAPI_E_SUCCESS && session != NULL);
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_connect_rejected(const char *user, const char *dn)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    CHECK(connect_as(user, dn, &session, &name, &prefix) == MAPI_E_LOGON_FAILED);
    CHECK(session == NULL && name[0] == '\0' && prefix[0] == '\0');
    return 0;
}

static int test_connect_other_users_dn(void)
{
    return test_connect_rejected("alice@example.invalid", ORG_OU "bob-0002");
}

static int test_connect_inactive(void)
{
    return test_connect_rejected("carol@example.invalid", ORG_OU "carol-0003");
}

static int test_connect_unknown_user(void)
{
    return test_connect_rejected("nobody@example.invalid", ORG_OU "alice-0001");
}

static int test_connect_filter_metacharacters(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    if (test_connect_rejected("a*b@example.invalid", ORG_OU "ab-0005")) return 1;
    CHECK(connect_as("a*b@example.invalid", ORG_OU "a_b-0004", &session, &name, &prefix) == MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    return 0;
}

static const uint32_t provisioned[] = { EMSMDBP_MAILBOX_ROOT, EMSMDBP_DEFERRED_ACTION, EMSMDBP_VIEWS,
    EMSMDBP_REMINDERS, EMSMDBP_TOP_INFORMATION_STORE, EMSMDBP_INBOX, EMSMDBP_OUTBOX, EMSMDBP_SENT_ITEMS,
    EMSMDBP_DELETED_ITEMS };
#define N_PROVISIONED (sizeof provisioned / sizeof provisioned[0])
static uint64_t first_fids[N_PROVISIONED + 1];

/* fids[N_PROVISIONED] is the Calendar, located by name under Top of Information Store like Outlook's lookups. */
static int provisioned_fids(struct emsmdbp_context *ctx, uint64_t *fids)
{
    size_t i;
    for (i = 0; i < N_PROVISIONED; i++)
        CHECK(openchangedb_get_SystemFolderID(ctx->oc_ctx, ctx->username, provisioned[i], fids + i) == MAPI_E_SUCCESS && fids[i]);
    CHECK(openchangedb_get_fid_by_name(ctx->oc_ctx, ctx->username, fids[4], "Calendar", fids + N_PROVISIONED) == MAPI_E_SUCCESS);
    return 0;
}

static int test_provision_native_mailbox(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    char *uri = NULL;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    if (provisioned_fids(session->ctx, first_fids)) return 1;
    /* Mailbox folder IDs must stay above the public folder range, which openchangedb's MySQL backend
       recognizes by the counter (is_public_folder_id); otherwise mailbox folders are stored as public. */
    for (size_t i = 0; i <= N_PROVISIONED; i++)
        CHECK(((first_fids[i] >> 56) | (((first_fids[i] >> 48) & 0xFF) << 8)) > 1000);
    /* Native folders have no mapistore URI until a backend offers their role. */
    CHECK(openchangedb_get_mapistoreURI(session, session->ctx->oc_ctx, "alice@example.invalid", first_fids[5], &uri, true)
        != MAPI_E_SUCCESS || uri == NULL || uri[0] == '\0');
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_provision_idempotent(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t again[N_PROVISIONED + 1];
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    if (provisioned_fids(session->ctx, again)) return 1;
    CHECK(memcmp(again, first_fids, sizeof again) == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

static uint64_t sync_issues;  /* created below; later tests give it an IMAP URI */

/* Outlook creates folders (RopCreateFolder) under native ones; with no backend for the role they stay native. */
static int test_create_native_subfolder(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *ipm, *created = NULL;
    struct SPropValue props[3];
    struct SRow row = { .cValues = 3, .lpProps = props };
    uint64_t fid, found = 0, cn;
    char *uri = NULL;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox != NULL);
    CHECK(emsmdbp_object_open_folder(session, session->ctx, mailbox, first_fids[4], &ipm) == MAPISTORE_SUCCESS);
    CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &fid) == MAPISTORE_SUCCESS);
    CHECK(openchangedb_get_new_changeNumber(session->ctx->oc_ctx, session->ctx->username, &cn) == MAPI_E_SUCCESS);
    props[0].ulPropTag = PR_DISPLAY_NAME_UNICODE; props[0].value.lpszW = "Sync Issues";
    props[1].ulPropTag = PR_CONTAINER_CLASS_UNICODE; props[1].value.lpszW = "IPF.Note";
    props[2].ulPropTag = PidTagChangeNumber; props[2].value.d = cn;
    CHECK(emsmdbp_object_create_folder(session->ctx, ipm, session, fid, &row, true, &created) == MAPI_E_SUCCESS && created);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, session->ctx->username, first_fids[4], "Sync Issues", &found)
        == MAPI_E_SUCCESS && found == fid);
    sync_issues = fid;
    CHECK(openchangedb_get_mapistoreURI(session, session->ctx->oc_ctx, "alice@example.invalid", fid, &uri, true)
        != MAPI_E_SUCCESS || uri == NULL || uri[0] == '\0');
    oc_emsmdb_disconnect(session);
    return 0;
}

static void source_key(uint8_t *key, const struct GUID *replica, uint64_t fid)
{
    int i;
    memcpy(key, replica, 16);
    for (i = 0; i < 6; i++) key[16 + i] = (fid >> (16 + 8 * i)) & 0xff;
}

/* Cached Outlook uploads its own folders (RopSyncImportHierarchyChange); one without PidTagContainerClass
   (e.g. "Quick Step Settings") must still be kept, natively. */
static int test_import_hierarchy_change_without_class(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *ipm;
    struct mapi_handles *fh;
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    struct mapi_SPropValue props[3];
    uint8_t parent_key[22], key[22];
    struct GUID replica;
    uint16_t replid, size = 0;
    uint32_t handles[2];
    uint64_t fid, found = 0;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox != NULL);
    CHECK(emsmdbp_object_open_folder(session, session->ctx, mailbox, first_fids[4], &ipm) == MAPISTORE_SUCCESS);
    CHECK(mapi_handles_add(session->ctx->handles_ctx, 0, &fh) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_set_private_data(fh, ipm) == MAPI_E_SUCCESS);
    handles[0] = fh->handle; handles[1] = 0xFFFFFFFF;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_SyncOpenCollector; req.handle_idx = 0;
    req.u.mapi_SyncOpenCollector.handle_idx = 1; req.u.mapi_SyncOpenCollector.IsContentsCollector = 0;
    CHECK(EcDoRpc_RopSyncOpenCollector(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);

    CHECK(openchangedb_get_MailboxReplica(session->ctx->oc_ctx, session->ctx->username, &replid, &replica) == MAPI_E_SUCCESS);
    CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &fid) == MAPISTORE_SUCCESS);
    source_key(parent_key, &replica, first_fids[4]);
    source_key(key, &replica, fid);
    props[0].ulPropTag = PidTagParentSourceKey; props[0].value.bin.cb = 22; props[0].value.bin.lpb = parent_key;
    props[1].ulPropTag = PidTagSourceKey; props[1].value.bin.cb = 22; props[1].value.bin.lpb = key;
    props[2].ulPropTag = PR_DISPLAY_NAME_UNICODE; props[2].value.lpszW = "Quick Step Settings";
    handles[0] = handles[1];
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_SyncImportHierarchyChange; req.handle_idx = 0;
    req.u.mapi_SyncImportHierarchyChange.HierarchyValues.cValues = 3;
    req.u.mapi_SyncImportHierarchyChange.HierarchyValues.lpProps = props;
    CHECK(EcDoRpc_RopSyncImportHierarchyChange(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, session->ctx->username, first_fids[4], "Quick Step Settings", &found)
        == MAPI_E_SUCCESS && found == fid);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Online mode: Outlook creates its search folders (Reminders) at the mailbox root; they stay native, not a backend's. */
static int test_create_search_folder_at_root(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox;
    struct mapi_handles *mh;
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    uint32_t handles[2];
    uint16_t size = 0;
    uint64_t found = 0;
    char *uri = NULL;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox != NULL);
    CHECK(mapi_handles_add(session->ctx->handles_ctx, 0, &mh) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_set_private_data(mh, mailbox) == MAPI_E_SUCCESS);
    handles[0] = mh->handle; handles[1] = 0xFFFFFFFF;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_CreateFolder; req.handle_idx = 0;
    req.u.mapi_CreateFolder.handle_idx = 1;
    req.u.mapi_CreateFolder.ulFolderType = FOLDER_SEARCH;
    req.u.mapi_CreateFolder.ulType = MAPI_FOLDER_UNICODE;
    req.u.mapi_CreateFolder.FolderName.lpszW = "Reminders";
    req.u.mapi_CreateFolder.FolderComment.lpszW = "";
    CHECK(EcDoRpc_RopCreateFolder(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_CreateFolder.folder_id != 0);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, session->ctx->username, mailbox->object.mailbox->folderID,
                                       "Reminders", &found) == MAPI_E_SUCCESS && found == repl.u.mapi_CreateFolder.folder_id);
    CHECK(openchangedb_get_mapistoreURI(session, session->ctx->oc_ctx, "alice@example.invalid", found, &uri, true)
        != MAPI_E_SUCCESS || uri == NULL || uri[0] == '\0');
    /* search criteria: none yet, then what Outlook set comes back */
    {
        struct EcDoRpc_MAPI_REQ sreq;
        struct EcDoRpc_MAPI_REPL srepl;
        uint32_t sh[1] = { handles[1] };
        uint64_t scope = mailbox->object.mailbox->folderID;
        memset(&sreq, 0, sizeof sreq); memset(&srepl, 0, sizeof srepl);
        sreq.opnum = op_MAPI_GetSearchCriteria;
        sreq.u.mapi_GetSearchCriteria.IncludeRestriction = 1; sreq.u.mapi_GetSearchCriteria.IncludeFolders = 1;
        CHECK(EcDoRpc_RopGetSearchCriteria(session, session->ctx, &sreq, &srepl, sh, &size) == MAPI_E_SUCCESS);
        CHECK(srepl.error_code == MAPI_E_NOT_INITIALIZED);
        memset(&sreq, 0, sizeof sreq); memset(&srepl, 0, sizeof srepl);
        sreq.opnum = op_MAPI_SetSearchCriteria;
        sreq.u.mapi_SetSearchCriteria.res.rt = RES_EXIST;
        sreq.u.mapi_SetSearchCriteria.res.res.resExist.ulPropTag = PidTagMessageClass;
        sreq.u.mapi_SetSearchCriteria.FolderIdCount = 1;
        sreq.u.mapi_SetSearchCriteria.FolderIds = &scope;
        sreq.u.mapi_SetSearchCriteria.SearchFlags = RESTART_SEARCH | RECURSIVE_SEARCH;
        CHECK(EcDoRpc_RopSetSearchCriteria(session, session->ctx, &sreq, &srepl, sh, &size) == MAPI_E_SUCCESS && srepl.error_code == MAPI_E_SUCCESS);
        memset(&sreq, 0, sizeof sreq); memset(&srepl, 0, sizeof srepl);
        sreq.opnum = op_MAPI_GetSearchCriteria;
        sreq.u.mapi_GetSearchCriteria.IncludeRestriction = 1; sreq.u.mapi_GetSearchCriteria.IncludeFolders = 1;
        CHECK(EcDoRpc_RopGetSearchCriteria(session, session->ctx, &sreq, &srepl, sh, &size) == MAPI_E_SUCCESS);
        CHECK(srepl.error_code == MAPI_E_SUCCESS && srepl.u.mapi_GetSearchCriteria.RestrictionDataSize > 0);
        CHECK(srepl.u.mapi_GetSearchCriteria.RestrictionData.rt == RES_EXIST &&
              srepl.u.mapi_GetSearchCriteria.RestrictionData.res.resExist.ulPropTag == PidTagMessageClass);
        CHECK(srepl.u.mapi_GetSearchCriteria.FolderIdCount == 1 && srepl.u.mapi_GetSearchCriteria.FolderIds[0] == scope);
        CHECK(srepl.u.mapi_GetSearchCriteria.SearchFlags == (0x1000 | RECURSIVE_SEARCH));
        /* the reply's size counts the restriction as it is pushed */
        CHECK(libmapiserver_RopGetSearchCriteria_size(&srepl) > srepl.u.mapi_GetSearchCriteria.RestrictionDataSize);
    }
    /* again, OPEN_IF_EXISTS: the same folder */
    memset(&repl, 0, sizeof repl);
    req.u.mapi_CreateFolder.ulFlags = OPEN_IF_EXISTS;
    CHECK(EcDoRpc_RopCreateFolder(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_CreateFolder.IsExistingFolder && repl.u.mapi_CreateFolder.folder_id == found);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* RopGetAddressTypes for an Outlook locale with no template of its own (en-GB) uses the en-US one. */
static int address_types(uint32_t lcid, enum MAPISTATUS *status, uint16_t *count)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct EcDoRpc_MAPI_REQ req = { .opnum = op_MAPI_AddressTypes };
    struct EcDoRpc_MAPI_REPL repl = {0};
    uint32_t handles[1] = { 0 };
    uint16_t size = 0;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    session->ctx->userLanguage = lcid;
    *status = EcDoRpc_RopGetAddressTypes(session, session->ctx, &req, &repl, handles, &size);
    *count = repl.u.mapi_AddressTypes.cValues;
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_address_types_locale_fallback(void)
{
    enum MAPISTATUS status;
    uint16_t count;
    if (address_types(0x416, &status, &count)) return 1;
    CHECK(status == MAPI_E_SUCCESS && count == 2);
    if (address_types(0x809, &status, &count)) return 1;
    CHECK(status == MAPI_E_SUCCESS && count == 2);
    return 0;
}

/* RopGetMessageStatus answers with RopId 0x20 (MS-OXCROPS; Outlook online aborts on 0x1F with E_UNEXPECTED). */
static int test_get_message_status_reply_ropid(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct EcDoRpc_MAPI_REQ req = { .opnum = op_MAPI_GetMessageStatus };
    struct EcDoRpc_MAPI_REPL repl = {0};
    uint32_t handles[1] = { 0xdeadbeef };	/* no such handle: the error reply carries the RopId too */
    uint16_t size = 0;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(EcDoRpc_RopGetMessageStatus(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.opnum == op_MAPI_SetMessageStatus && repl.error_code != MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A backend offering only the mail role: it must take over the native Inbox, keeping its folder ID. */
static enum mapistore_error fake_list_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                               struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "fake://inbox/");
    entry->name = talloc_strdup(entry, "Inbox");
    entry->main_folder = true;
    entry->role = MAPISTORE_MAIL_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fake_backend_init(void) { return MAPISTORE_SUCCESS; }

static int test_provision_backend_takes_over_inbox(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t again[N_PROVISIONED + 1];
    char *uri = NULL;
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "fake"; fake.backend.description = "test"; fake.backend.namespace = "fake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = fake_list_contexts;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    if (provisioned_fids(session->ctx, again)) return 1;
    CHECK(memcmp(again, first_fids, sizeof again) == 0);
    CHECK(openchangedb_get_mapistoreURI(session, session->ctx->oc_ctx, "alice@example.invalid", first_fids[5], &uri, true)
        == MAPI_E_SUCCESS && strcmp(uri, "fake://inbox/") == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A later backend offering the fallback role (as M3's may) must not break logon of a native mailbox. */
static enum mapistore_error fake_fallback_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                                   struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "fakefb://fallback/");
    entry->name = talloc_strdup(entry, "Fallback");
    entry->main_folder = true;
    entry->role = MAPISTORE_FALLBACK_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}

static int test_provision_fallback_after_native(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "fakefb"; fake.backend.description = "test"; fake.backend.namespace = "fakefb://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = fake_fallback_contexts;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A backend offering the Drafts role (IMAP \Drafts) takes over the native special folder, keeping its ID. */
static enum mapistore_error drafts_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                            struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "fakedr://drafts/");
    entry->name = talloc_strdup(entry, "Drafts");
    entry->main_folder = true;
    entry->role = MAPISTORE_DRAFTS_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}

static int test_provision_backend_takes_over_drafts(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t ipm, before, after;
    char *uri = NULL;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_TOP_INFORMATION_STORE, &ipm) == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, "alice@example.invalid", ipm, "Drafts", &before) == MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "fakedr"; fake.backend.description = "test"; fake.backend.namespace = "fakedr://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = drafts_contexts;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, "alice@example.invalid", ipm, "Drafts", &after) == MAPI_E_SUCCESS);
    CHECK(after == before);
    CHECK(openchangedb_get_mapistoreURI(session, session->ctx->oc_ctx, "alice@example.invalid", after, &uri, true)
        == MAPI_E_SUCCESS && uri && strcmp(uri, "fakedr://drafts/") == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A backend offering the Outbox role (the IMAP mailbox Outbox, M4) takes over the native Outbox, keeping its ID. */
static enum mapistore_error outbox_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                            struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "fakeob://outbox/");
    entry->name = talloc_strdup(entry, "Outbox");
    entry->main_folder = true;
    entry->role = MAPISTORE_OUTBOX_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}

static int test_outbox_taken_over(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t before, after;
    char *uri = NULL;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_OUTBOX, &before) == MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "fakeob"; fake.backend.description = "test"; fake.backend.namespace = "fakeob://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = outbox_contexts;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_OUTBOX, &after) == MAPI_E_SUCCESS);
    CHECK(after == before);
    CHECK(openchangedb_get_mapistoreURI(session, session->ctx->oc_ctx, "alice@example.invalid", after, &uri, true)
        == MAPI_E_SUCCESS && uri && strcmp(uri, "fakeob://outbox/") == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Outlook keeps rules and views as FAI messages (MS-OXCMSG 2.2.1.2) in mail folders; a backend that cannot
   store them (IMAP) must not see them: they live in openchangedb, on the backend root folder's record. */
static unsigned fai_backend_creates;
static int fai_root_marker;
static enum mapistore_error sent_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                          struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "faifake://sent/");
    entry->name = talloc_strdup(entry, "Sent Items");
    entry->main_folder = true;
    entry->role = MAPISTORE_SENTITEMS_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fai_create_context(TALLOC_CTX *mem, struct mapistore_connection_info *ci,
                                               struct indexing_context *ictx, const char *uri, void **ctx)
{ *ctx = &fai_root_marker; return MAPISTORE_SUCCESS; }
static enum mapistore_error fai_root_folder(void *ctx, TALLOC_CTX *mem, uint64_t fid, void **folder)
{ *folder = &fai_root_marker; return MAPISTORE_SUCCESS; }
static enum mapistore_error fai_open_message(void *folder, TALLOC_CTX *mem, uint64_t mid, bool rw, void **msg)
{ return MAPISTORE_ERR_NOT_FOUND; }
static enum mapistore_error fai_delete_message(void *folder, uint64_t mid, uint8_t flags)
{ return MAPISTORE_ERR_NOT_FOUND; }
static enum mapistore_error fai_create_message(void *folder, TALLOC_CTX *mem, uint64_t mid, uint8_t fai, void **msg)
{ fai_backend_creates++; return MAPISTORE_ERR_DENIED; }
static enum mapistore_error fai_set_props(void *object, struct SRow *row) { return MAPISTORE_SUCCESS; }
static enum mapistore_error fai_get_props(void *object, TALLOC_CTX *mem, uint16_t count, enum MAPITAGS *tags,
                                          struct mapistore_property_data *data)
{
    uint16_t i;
    for (i = 0; i < count; i++) data[i].error = MAPISTORE_ERR_NOT_FOUND;
    return MAPISTORE_SUCCESS;
}

/* RopFindRow on the folder's FAI table with Outlook's lookup for its junk e-mail rule (MS-OXORULE 2.2.4):
   AND(class == IPM.ExtendedRule.Message, EXIST(rule name), rule name == name). Returns the ROP error code. */
static uint32_t find_rule_with(oc_emsmdb_session *session, uint32_t folder_handle, const char *name,
                               const struct mapi_SRestriction *extra)
{
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    struct mapi_SRestriction_and terms[3];
    uint32_t handles[2] = { folder_handle, 0xFFFFFFFF };
    uint16_t size = 0;

    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_GetContentsTable; req.handle_idx = 0;
    req.u.mapi_GetContentsTable.handle_idx = 1; req.u.mapi_GetContentsTable.TableFlags = TableFlags_Associated;
    if (EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, handles, &size) != MAPI_E_SUCCESS ||
        repl.error_code != MAPI_E_SUCCESS) return 0xFFFFFFFF;
    { /* The columns Outlook sets (RopSetColumns) before it looks the rule up. */
        static enum MAPITAGS columns[] = { PidTagMid, PidTagRuleMessageName };
        struct mapi_handles *th;
        void *to;
        if (mapi_handles_search(session->ctx->handles_ctx, handles[1], &th) != MAPI_E_SUCCESS ||
            mapi_handles_get_private_data(th, &to) != MAPI_E_SUCCESS || !to) return 0xFFFFFFFF;
        ((struct emsmdbp_object *) to)->object.table->prop_count = 2;
        ((struct emsmdbp_object *) to)->object.table->properties = columns;
    }

    memset(terms, 0, sizeof terms);
    terms[0].rt = RES_PROPERTY; terms[0].res.resProperty.relop = RELOP_EQ;
    terms[0].res.resProperty.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
    terms[0].res.resProperty.lpProp.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
    terms[0].res.resProperty.lpProp.value.lpszW = "IPM.ExtendedRule.Message";
    terms[1].rt = RES_EXIST; terms[1].res.resExist.ulPropTag = PidTagRuleMessageName;
    terms[2].rt = RES_PROPERTY; terms[2].res.resProperty.relop = RELOP_EQ;
    terms[2].res.resProperty.ulPropTag = PidTagRuleMessageName;
    terms[2].res.resProperty.lpProp.ulPropTag = PidTagRuleMessageName;
    terms[2].res.resProperty.lpProp.value.lpszW = name;
    if (!extra) {
        memset(&req, 0, sizeof req);
        req.u.mapi_FindRow.res.rt = RES_AND;
        req.u.mapi_FindRow.res.res.resAnd.cRes = 3;
        req.u.mapi_FindRow.res.res.resAnd.res = terms;
    } else {
        memset(&req, 0, sizeof req);
        req.u.mapi_FindRow.res = *extra;
    }
    memset(&repl, 0, sizeof repl);
    handles[0] = handles[1];
    req.opnum = op_MAPI_FindRow; req.handle_idx = 0;
    req.u.mapi_FindRow.ulFlags = DIR_FORWARD; req.u.mapi_FindRow.origin = BOOKMARK_BEGINNING;
    if (EcDoRpc_RopFindRow(session, session->ctx, &req, &repl, handles, &size) != MAPI_E_SUCCESS) return 0xFFFFFFFF;
    if (repl.error_code == MAPI_E_SUCCESS && !repl.u.mapi_FindRow.HasRowData) return 0xFFFFFFFE;
    return repl.error_code;
}

static uint32_t find_rule(oc_emsmdb_session *session, uint32_t folder_handle, const char *name)
{
    return find_rule_with(session, folder_handle, name, NULL);
}

static int test_fai_in_backend_root_kept_in_openchangedb(void)
{
    static uint8_t rules_blob[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *sent, *msg;
    struct mapi_handles *fh, *mh;
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    struct SPropValue prop[2] = { { .ulPropTag = PR_MESSAGE_CLASS_UNICODE, .value.lpszW = "IPM.ExtendedRule.Message" },
                                  { .ulPropTag = PidTagRuleMessageName, .value.lpszW = "Junk E-mail Rule" } };
    struct SRow row = { .cValues = 2, .lpProps = prop };
    uint32_t handles[3];
    uint16_t size = 0;
    uint64_t fid, mid;
    void *data;

    /* openchangedb's attribute names back to tags */
    CHECK(openchangedb_property_get_tag("Unknown7ff10102") == 0x7FF10102);
    CHECK(openchangedb_property_get_tag("PidTagChangeNumber") == PidTagChangeNumber);
    CHECK(openchangedb_property_get_tag("PidTagSubject") == PR_SUBJECT_UNICODE && !openchangedb_property_get_tag("Nonsense"));
    /* a string keeps a string name when its id is shared with a non-string property (the link's group name) */
    CHECK(openchangedb_property_get_tag(openchangedb_property_get_attribute(PidTagWlinkGroupName)) == PidTagWlinkGroupName);

    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "faifake"; fake.backend.description = "test"; fake.backend.namespace = "faifake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = sent_contexts;
    fake.backend.create_context = fai_create_context; fake.context.get_root_folder = fai_root_folder;
    fake.folder.create_message = fai_create_message; fake.folder.open_message = fai_open_message;
    fake.folder.delete_message = fai_delete_message;
    fake.properties.set_properties = fai_set_props; fake.properties.get_properties = fai_get_props;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_SENT_ITEMS, &fid) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapi_handles_add(session->ctx->handles_ctx, 0, &fh) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_open_folder(fh, session->ctx, mailbox, fid, &sent) == MAPISTORE_SUCCESS);
    CHECK(emsmdbp_is_mapistore(sent) && mapi_handles_set_private_data(fh, sent) == MAPI_E_SUCCESS);

    /* RopCreateMessage (associated), as Outlook sends it for a rule. */
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = fh->handle; handles[1] = handles[2] = 0xFFFFFFFF;
    req.opnum = op_MAPI_CreateMessage; req.handle_idx = 0;
    req.u.mapi_CreateMessage.handle_idx = 1; req.u.mapi_CreateMessage.CodePageId = 0x4e4;
    req.u.mapi_CreateMessage.FolderId = fid; req.u.mapi_CreateMessage.AssociatedFlag = 1;
    CHECK(EcDoRpc_RopCreateMessage(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && fai_backend_creates == 0);
    mid = repl.u.mapi_CreateMessage.MessageId.MessageId;
    CHECK(mapi_handles_search(session->ctx->handles_ctx, handles[1], &mh) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_get_private_data(mh, &data) == MAPI_E_SUCCESS && (msg = data) && !emsmdbp_is_mapistore(msg));
    CHECK(emsmdbp_object_set_properties(session->ctx, msg, &row) == MAPI_E_SUCCESS);

    /* Outlook writes the rules blob through a stream and saves the message before it releases the stream. */
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_OpenStream; req.handle_idx = 1;
    req.u.mapi_OpenStream.handle_idx = 2; req.u.mapi_OpenStream.PropertyTag = PidTagRwRulesStream;
    req.u.mapi_OpenStream.OpenModeFlags = OpenStream_Create;
    CHECK(EcDoRpc_RopOpenStream(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_WriteStream; req.handle_idx = 2;
    req.u.mapi_WriteStream.data = data_blob_const(rules_blob, sizeof rules_blob);
    CHECK(EcDoRpc_RopWriteStream(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);

    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_SaveChangesMessage; req.handle_idx = 0;
    req.u.mapi_SaveChangesMessage.handle_idx = 1; req.u.mapi_SaveChangesMessage.SaveFlags = KeepOpenReadWrite;
    handles[0] = handles[1];
    CHECK(EcDoRpc_RopSaveChangesMessage(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);
    {
        void *saved = NULL, *reopened = NULL;
        CHECK(openchangedb_message_open(session, session->ctx->oc_ctx, "alice@example.invalid", mid, fid, &reopened, NULL) == MAPI_E_SUCCESS);
        CHECK(openchangedb_message_get_property(session, session->ctx->oc_ctx, reopened, PidTagRwRulesStream, &saved) == MAPI_E_SUCCESS);
        CHECK(((struct Binary_r *) saved)->cb == sizeof rules_blob && memcmp(((struct Binary_r *) saved)->lpb, rules_blob, sizeof rules_blob) == 0);
        /* saved with a change number, so ICS sends it to the user's other clients */
        CHECK(openchangedb_message_get_property(session, session->ctx->oc_ctx, reopened, PidTagChangeNumber, &saved) == MAPI_E_SUCCESS &&
              *(uint64_t *) saved != 0);
        /* and ICS learns its properties from openchangedb (the FAI table only lists a folder's) */
        {
            struct SPropTagArray *own = NULL;
            uint32_t k;
            bool rules = false, cls = false;
            CHECK(openchangedb_message_get_proptags(session, session->ctx->oc_ctx, reopened, &own) == MAPI_E_SUCCESS);
            for (k = 0; k < own->cValues; k++) {
                rules |= own->aulPropTag[k] == PidTagRwRulesStream;
                cls |= own->aulPropTag[k] == PR_MESSAGE_CLASS_UNICODE;
            }
            CHECK(rules && cls);
        }
    }

    /* Outlook's other order: it releases the stream (RopRelease) before it saves the message. */
    {
        uint32_t h2[3] = { fh->handle, 0xFFFFFFFF, 0xFFFFFFFF };
        void *saved = NULL, *reopened = NULL;
        uint64_t mid3;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_CreateMessage; req.handle_idx = 0;
        req.u.mapi_CreateMessage.handle_idx = 1; req.u.mapi_CreateMessage.CodePageId = 0x4e4;
        req.u.mapi_CreateMessage.FolderId = fid; req.u.mapi_CreateMessage.AssociatedFlag = 1;
        CHECK(EcDoRpc_RopCreateMessage(session, session->ctx, &req, &repl, h2, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        mid3 = repl.u.mapi_CreateMessage.MessageId.MessageId;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_OpenStream; req.handle_idx = 1;
        req.u.mapi_OpenStream.handle_idx = 2; req.u.mapi_OpenStream.PropertyTag = PidTagRwRulesStream;
        req.u.mapi_OpenStream.OpenModeFlags = OpenStream_Create;
        CHECK(EcDoRpc_RopOpenStream(session, session->ctx, &req, &repl, h2, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_WriteStream; req.handle_idx = 2;
        req.u.mapi_WriteStream.data = data_blob_const(rules_blob, sizeof rules_blob);
        CHECK(EcDoRpc_RopWriteStream(session, session->ctx, &req, &repl, h2, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        CHECK(mapi_handles_delete(session->ctx->handles_ctx, h2[2]) == MAPI_E_SUCCESS);  /* RopRelease */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SaveChangesMessage; req.handle_idx = 0;
        req.u.mapi_SaveChangesMessage.handle_idx = 1; req.u.mapi_SaveChangesMessage.SaveFlags = KeepOpenReadWrite;
        CHECK(EcDoRpc_RopSaveChangesMessage(session, session->ctx, &req, &repl, h2, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        CHECK(openchangedb_message_open(session, session->ctx->oc_ctx, "alice@example.invalid", mid3, fid, &reopened, NULL) == MAPI_E_SUCCESS);
        CHECK(openchangedb_message_get_property(session, session->ctx->oc_ctx, reopened, PidTagRwRulesStream, &saved) == MAPI_E_SUCCESS);
        CHECK(((struct Binary_r *) saved)->cb == sizeof rules_blob);
        CHECK(openchangedb_message_delete(session->ctx->oc_ctx, "alice@example.invalid", fid, mid3) == MAPI_E_SUCCESS);
    }

    /* The FAI contents table of the backend folder lists it. */
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = fh->handle; handles[1] = 0xFFFFFFFF;
    req.opnum = op_MAPI_GetContentsTable; req.handle_idx = 0;
    req.u.mapi_GetContentsTable.handle_idx = 1; req.u.mapi_GetContentsTable.TableFlags = TableFlags_Associated;
    CHECK(EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_GetContentsTable.RowCount == 1);

    /* And it opens by ID, with the class it was saved with. */
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = fh->handle; handles[1] = 0xFFFFFFFF;
    req.opnum = op_MAPI_OpenMessage; req.handle_idx = 0;
    req.u.mapi_OpenMessage.handle_idx = 1; req.u.mapi_OpenMessage.CodePageId = 0x4e4;
    req.u.mapi_OpenMessage.FolderId = fid; req.u.mapi_OpenMessage.MessageId = mid;
    req.u.mapi_OpenMessage.OpenModeFlags = ReadOnly;
    CHECK(EcDoRpc_RopOpenMessage(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);
    CHECK(mapi_handles_search(session->ctx->handles_ctx, handles[1], &mh) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_get_private_data(mh, &data) == MAPI_E_SUCCESS && (msg = data) && !emsmdbp_is_mapistore(msg));
    /* Read from openchangedb directly: the provider's property path needs SamDB, absent here. */
    CHECK(openchangedb_message_get_property(session, session->ctx->oc_ctx, msg->backend_object, PR_MESSAGE_CLASS_UNICODE, &data)
        == MAPI_E_SUCCESS && strcmp(data, "IPM.ExtendedRule.Message") == 0);
    CHECK(find_rule(session, fh->handle, "Junk E-mail Rule") == MAPI_E_SUCCESS);
    CHECK(find_rule(session, fh->handle, "Other Rule") == MAPI_E_NOT_FOUND);
    /* Outlook's other lookups: a class prefix (RES_CONTENT), NOT; a term not evaluated finds nothing */
    {
        struct mapi_SRestriction r, *not_inner;
        memset(&r, 0, sizeof r);
        r.rt = RES_CONTENT; r.res.resContent.fuzzy = 0x00010002;	/* FL_PREFIX | FL_IGNORECASE */
        r.res.resContent.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
        r.res.resContent.lpProp.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
        r.res.resContent.lpProp.value.lpszW = "ipm.extendedrule";
        CHECK(find_rule_with(session, fh->handle, NULL, &r) == MAPI_E_SUCCESS);
        r.res.resContent.lpProp.value.lpszW = "IPM.Configuration";
        CHECK(find_rule_with(session, fh->handle, NULL, &r) == MAPI_E_NOT_FOUND);
        memset(&r, 0, sizeof r);
        r.rt = RES_NOT;
        not_inner = (struct mapi_SRestriction *) &r.res.resNot.res;	/* the IDL's wrap holds the inner one */
        not_inner->rt = RES_EXIST; not_inner->res.resExist.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
        CHECK(find_rule_with(session, fh->handle, NULL, &r) == MAPI_E_NOT_FOUND);
        memset(&r, 0, sizeof r);
        r.rt = RES_SIZE; r.res.resSize.relop = RELOP_GE; r.res.resSize.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
        CHECK(find_rule_with(session, fh->handle, NULL, &r) == MAPI_E_NOT_FOUND);
    }

    /* Cached mode uploads FAI messages instead (RopSynchronizationImportMessageChange). */
    {
        struct emsmdbp_object *sync = emsmdbp_object_synccontext_init(fh, session->ctx, sent);
        struct mapi_handles *sh;
        struct Binary_r *key = NULL;
        struct mapi_SPropValue vals[2];
        uint64_t mid2;
        CHECK(sync && mapi_handles_add(session->ctx->handles_ctx, 0, &sh) == MAPI_E_SUCCESS);
        CHECK(mapi_handles_set_private_data(sh, sync) == MAPI_E_SUCCESS);
        CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &mid2) == MAPISTORE_SUCCESS);
        CHECK(emsmdbp_source_key_from_fmid(session, session->ctx, "alice@example.invalid", mid2, &key) == MAPISTORE_SUCCESS && key);
        vals[0].ulPropTag = PidTagSourceKey; vals[0].value.bin.cb = key->cb; vals[0].value.bin.lpb = key->lpb;
        vals[1].ulPropTag = PidTagMessageClass; vals[1].value.lpszW = "IPM.Microsoft.FolderDesign.NamedView";
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        handles[0] = sh->handle; handles[1] = 0xFFFFFFFF;
        req.opnum = op_MAPI_SyncImportMessageChange; req.handle_idx = 0;
        req.u.mapi_SyncImportMessageChange.handle_idx = 1;
        req.u.mapi_SyncImportMessageChange.ImportFlag = ImportFlag_Associated;
        req.u.mapi_SyncImportMessageChange.PropertyValues.cValues = 2;
        req.u.mapi_SyncImportMessageChange.PropertyValues.lpProps = vals;
        CHECK(EcDoRpc_RopSyncImportMessageChange(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(repl.error_code == MAPI_E_SUCCESS && fai_backend_creates == 0);

        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SaveChangesMessage; req.handle_idx = 0;
        req.u.mapi_SaveChangesMessage.handle_idx = 1; req.u.mapi_SaveChangesMessage.SaveFlags = KeepOpenReadWrite;
        handles[0] = handles[1];
        CHECK(EcDoRpc_RopSaveChangesMessage(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(repl.error_code == MAPI_E_SUCCESS);

        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        handles[0] = fh->handle; handles[1] = 0xFFFFFFFF;
        req.opnum = op_MAPI_GetContentsTable; req.handle_idx = 0;
        req.u.mapi_GetContentsTable.handle_idx = 1; req.u.mapi_GetContentsTable.TableFlags = TableFlags_Associated;
        CHECK(EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_GetContentsTable.RowCount == 2);

        /* Outlook's rules wizard restricts the FAI table to rule messages (RopRestrict), then reads the rows. */
        {
            static enum MAPITAGS columns[] = { PidTagMid };
            struct mapi_handles *th;
            struct emsmdbp_object *to;
            enum MAPISTATUS *rv = NULL;
            void **dp, *td;
            CHECK(mapi_handles_search(session->ctx->handles_ctx, handles[1], &th) == MAPI_E_SUCCESS);
            CHECK(mapi_handles_get_private_data(th, &td) == MAPI_E_SUCCESS && (to = td));
            to->object.table->prop_count = 1; to->object.table->properties = columns;
            memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
            handles[0] = handles[1];
            req.opnum = op_MAPI_Restrict; req.handle_idx = 0;
            req.u.mapi_Restrict.restrictions.rt = RES_PROPERTY;
            req.u.mapi_Restrict.restrictions.res.resProperty.relop = RELOP_EQ;
            req.u.mapi_Restrict.restrictions.res.resProperty.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
            req.u.mapi_Restrict.restrictions.res.resProperty.lpProp.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
            req.u.mapi_Restrict.restrictions.res.resProperty.lpProp.value.lpszW = "IPM.ExtendedRule.Message";
            CHECK(EcDoRpc_RopRestrict(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
            CHECK(repl.error_code == MAPI_E_SUCCESS && to->object.table->denominator == 1);
            dp = emsmdbp_object_table_get_row_props(session, session->ctx, to, 0, MAPISTORE_PREFILTERED_QUERY, &rv);
            CHECK(dp && rv[0] == MAPI_E_SUCCESS && *(uint64_t *) dp[0] == mid);
            /* An empty restriction (AND of nothing) shows every row again. */
            memset(&req.u.mapi_Restrict.restrictions, 0, sizeof req.u.mapi_Restrict.restrictions);
            req.u.mapi_Restrict.restrictions.rt = RES_AND;
            CHECK(EcDoRpc_RopRestrict(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
            CHECK(repl.error_code == MAPI_E_SUCCESS && to->object.table->denominator == 2);
        }

        /* Deleting a rule deletes its FAI message. */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        handles[0] = fh->handle;
        req.opnum = op_MAPI_DeleteMessages; req.handle_idx = 0;
        req.u.mapi_DeleteMessages.cn_ids = 2;
        req.u.mapi_DeleteMessages.message_ids = (uint64_t []) { mid, mid2 };
        CHECK(EcDoRpc_RopDeleteMessages(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(repl.error_code == MAPI_E_SUCCESS);
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        handles[0] = fh->handle; handles[1] = 0xFFFFFFFF;
        req.opnum = op_MAPI_GetContentsTable; req.handle_idx = 0;
        req.u.mapi_GetContentsTable.handle_idx = 1; req.u.mapi_GetContentsTable.TableFlags = TableFlags_Associated;
        CHECK(EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_GetContentsTable.RowCount == 0);
        /* recorded, so ICS tells the user's other clients */
        {
            struct UI8Array_r *gone = emsmdbp_native_messages_gone(session, session->ctx, fid);
            CHECK(gone && gone->cValues == 2 && gone->lpui8[0] == mid && gone->lpui8[1] == mid2);
        }
    }
    /* A message of an openchangedb folder deletes too (it answered MAPI_E_NO_SUPPORT) */
    {
        struct emsmdbp_object *ipm_folder;
        struct mapi_handles *ih;
        uint32_t h4[3];
        uint64_t ipm, nmid;
        struct UI8Array_r *gone;
        CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_TOP_INFORMATION_STORE, &ipm) == MAPI_E_SUCCESS);
        CHECK(mapi_handles_add(session->ctx->handles_ctx, 0, &ih) == MAPI_E_SUCCESS);
        CHECK(emsmdbp_object_open_folder(ih, session->ctx, mailbox, ipm, &ipm_folder) == MAPISTORE_SUCCESS);
        CHECK(!emsmdbp_is_mapistore(ipm_folder) && mapi_handles_set_private_data(ih, ipm_folder) == MAPI_E_SUCCESS);
        h4[0] = ih->handle; h4[1] = h4[2] = 0xFFFFFFFF;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_CreateMessage; req.u.mapi_CreateMessage.handle_idx = 1;
        req.u.mapi_CreateMessage.CodePageId = 0x4e4; req.u.mapi_CreateMessage.FolderId = ipm;
        CHECK(EcDoRpc_RopCreateMessage(session, session->ctx, &req, &repl, h4, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        nmid = repl.u.mapi_CreateMessage.MessageId.MessageId;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SaveChangesMessage; req.u.mapi_SaveChangesMessage.handle_idx = 1;
        req.u.mapi_SaveChangesMessage.SaveFlags = KeepOpenReadWrite;
        h4[0] = h4[1];
        CHECK(EcDoRpc_RopSaveChangesMessage(session, session->ctx, &req, &repl, h4, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        /* ICS sends it: openchangedb gives no recipient columns (crashed the server, ultrareview) */
        {
            struct emsmdbp_object *nm = NULL;
            struct mapistore_message *mm = NULL;
            struct emsmdbp_object_synccontext *nsc = talloc_zero(session, struct emsmdbp_object_synccontext);
            struct oxcfxics_sync_data *nsd = talloc_zero(session, struct oxcfxics_sync_data);
            CHECK(nsc && nsd && (nsd->ndr = ndr_push_init_ctx(nsd)) && (nsd->cutmarks_ndr = ndr_push_init_ctx(nsd)));
            CHECK(emsmdbp_object_message_open(session, session->ctx, ipm_folder, ipm, nmid, false, &nm, &mm) == MAPISTORE_SUCCESS);
            oxcfxics_push_messageChange_recipients(session->ctx, nsd, nm, mm);
            oxcfxics_push_messageChange_attachments(session->ctx, nsc, nsd, nm);
            CHECK(nsd->ndr->offset > 0);
            /* a message saved before change numbers (none yet): saves on one handle (KeepOpenReadWrite)
               each store a newer one */
            {
                uint64_t cn[2], omid;
                void *old = NULL;
                struct emsmdbp_object *om = NULL;
                int k;
                CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &omid) == MAPISTORE_SUCCESS);
                CHECK(openchangedb_message_create(session, session->ctx->oc_ctx, "alice@example.invalid", omid, ipm, false, &old) == MAPI_E_SUCCESS);
                CHECK(openchangedb_message_save(session->ctx->oc_ctx, old, 0) == MAPI_E_SUCCESS);
                CHECK(emsmdbp_object_message_open(session, session->ctx, ipm_folder, ipm, omid, true, &om, NULL) == MAPISTORE_SUCCESS);
                for (k = 0; k < 2; k++) {
                    struct emsmdbp_object *re = NULL;
                    void *v = NULL;
                    CHECK(emsmdbp_native_message_stamp(session->ctx, om->backend_object) == MAPI_E_SUCCESS);
                    CHECK(openchangedb_message_save(session->ctx->oc_ctx, om->backend_object, 0) == MAPI_E_SUCCESS);
                    CHECK(emsmdbp_object_message_open(session, session->ctx, ipm_folder, ipm, omid, false, &re, NULL) == MAPISTORE_SUCCESS);
                    CHECK(openchangedb_message_get_property(re, session->ctx->oc_ctx, re->backend_object, PidTagChangeNumber, &v) == MAPI_E_SUCCESS && v);
                    cn[k] = *(uint64_t *) v;
                    talloc_free(re);
                }
                CHECK(cn[1] > cn[0]);
            }
            talloc_free(nm);
        }
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        h4[0] = ih->handle;
        req.opnum = op_MAPI_DeleteMessages;
        req.u.mapi_DeleteMessages.cn_ids = 1;
        req.u.mapi_DeleteMessages.message_ids = &nmid;
        CHECK(EcDoRpc_RopDeleteMessages(session, session->ctx, &req, &repl, h4, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        gone = emsmdbp_native_messages_gone(session, session->ctx, ipm);
        CHECK(gone && gone->cValues == 1 && gone->lpui8[0] == nmid);
        /* Deleting it in cached mode moves it to Deleted Items, another store: refused, Outlook copies it there
           itself, and it leaves openchangedb (it stayed in Notes, lab 2026-12-10) */
        {
            struct emsmdbp_object *msync = emsmdbp_object_synccontext_init(ih, session->ctx, ipm_folder);
            struct mapi_handles *msh;
            struct Binary_r *fkey = NULL, *mkey = NULL, *dkey = NULL;
            void *created = NULL, *v = NULL;
            uint64_t mmid, dmid;
            CHECK(msync && mapi_handles_add(session->ctx->handles_ctx, 0, &msh) == MAPI_E_SUCCESS);
            CHECK(mapi_handles_set_private_data(msh, msync) == MAPI_E_SUCCESS);
            CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &mmid) == MAPISTORE_SUCCESS);
            CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &dmid) == MAPISTORE_SUCCESS);
            CHECK(openchangedb_message_create(session, session->ctx->oc_ctx, "alice@example.invalid", mmid, ipm, false, &created) == MAPI_E_SUCCESS);
            CHECK(openchangedb_message_save(session->ctx->oc_ctx, created, 0) == MAPI_E_SUCCESS);
            CHECK(emsmdbp_source_key_from_fmid(session, session->ctx, "alice@example.invalid", ipm, &fkey) == MAPISTORE_SUCCESS);
            CHECK(emsmdbp_source_key_from_fmid(session, session->ctx, "alice@example.invalid", mmid, &mkey) == MAPISTORE_SUCCESS);
            CHECK(emsmdbp_source_key_from_fmid(session, session->ctx, "alice@example.invalid", dmid, &dkey) == MAPISTORE_SUCCESS);
            memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
            h4[0] = msh->handle;
            req.opnum = op_MAPI_SyncImportMessageMove; req.handle_idx = 0;
            req.u.mapi_SyncImportMessageMove.SourceFolderIdSize = fkey->cb; req.u.mapi_SyncImportMessageMove.SourceFolderId = fkey->lpb;
            req.u.mapi_SyncImportMessageMove.SourceMessageIdSize = mkey->cb; req.u.mapi_SyncImportMessageMove.SourceMessageId = mkey->lpb;
            req.u.mapi_SyncImportMessageMove.DestinationMessageIdSize = dkey->cb; req.u.mapi_SyncImportMessageMove.DestinationMessageId = dkey->lpb;
            CHECK(EcDoRpc_RopSyncImportMessageMove(session, session->ctx, &req, &repl, h4, &size) == MAPI_E_SUCCESS);
            CHECK(repl.error_code == MAPI_E_NO_SUPPORT);
            CHECK(openchangedb_message_open(session, session->ctx->oc_ctx, "alice@example.invalid", mmid, ipm, &v, NULL) != MAPI_E_SUCCESS);
            gone = emsmdbp_native_messages_gone(session, session->ctx, ipm);
            CHECK(gone && gone->cValues == 2 && gone->lpui8[1] == mmid);
            /* Outlook then deletes it from the source folder: already gone, that is a success (it was NOT_FOUND, lab) */
            {
                struct SBinary_short skey = { .cb = mkey->cb, .lpb = mkey->lpb };
                struct mapi_SPropValue dprop = { .ulPropTag = (PidTagSourceKey & 0xFFFF0000) | PT_MV_BINARY };
                dprop.value.MVbin.cValues = 1; dprop.value.MVbin.bin = &skey;
                memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
                h4[0] = msh->handle;
                req.opnum = op_MAPI_SyncImportDeletes; req.handle_idx = 0;
                req.u.mapi_SyncImportDeletes.PropertyValues.cValues = 1;
                req.u.mapi_SyncImportDeletes.PropertyValues.lpProps = &dprop;
                CHECK(EcDoRpc_RopSyncImportDeletes(session, session->ctx, &req, &repl, h4, &size) == MAPI_E_SUCCESS);
                CHECK(repl.error_code == MAPI_E_SUCCESS);
            }
        }
    }
    /* SortTable on the native FAI table: openchangedb never applied it. Outlook walks its configuration messages
       in class order from FindRow(class > "IPM.Configuration.") and made a new one per start without (lab). */
    {
        static const char *const classes[] = { "IPM.Configuration.Zeta", "IPM.Configuration.Alpha" };
        static enum MAPITAGS cols[] = { PidTagMid, PR_MESSAGE_CLASS_UNICODE };
        struct SPropValue cp = { .ulPropTag = PR_MESSAGE_CLASS_UNICODE };
        struct SRow crow = { .cValues = 1, .lpProps = &cp };
        struct SSortOrder byclass = { .ulPropTag = PR_MESSAGE_CLASS_UNICODE, .ulOrder = TABLE_SORT_ASCEND };
        struct emsmdbp_object_table *t;
        struct mapi_handles *th;
        uint32_t h3[3], i, k;
        char *prev = NULL, *cls;
        void *to, *v;
        for (k = 0; k < 2; k++) {
            h3[0] = fh->handle; h3[1] = h3[2] = 0xFFFFFFFF;
            memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
            req.opnum = op_MAPI_CreateMessage; req.u.mapi_CreateMessage.handle_idx = 1;
            req.u.mapi_CreateMessage.CodePageId = 0x4e4; req.u.mapi_CreateMessage.FolderId = fid;
            req.u.mapi_CreateMessage.AssociatedFlag = 1;
            CHECK(EcDoRpc_RopCreateMessage(session, session->ctx, &req, &repl, h3, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
            CHECK(mapi_handles_search(session->ctx->handles_ctx, h3[1], &mh) == MAPI_E_SUCCESS &&
                  mapi_handles_get_private_data(mh, &data) == MAPI_E_SUCCESS && data);
            cp.value.lpszW = classes[k];
            CHECK(emsmdbp_object_set_properties(session->ctx, data, &crow) == MAPI_E_SUCCESS);
            memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
            req.opnum = op_MAPI_SaveChangesMessage; req.u.mapi_SaveChangesMessage.handle_idx = 1;
            req.u.mapi_SaveChangesMessage.SaveFlags = KeepOpenReadWrite;
            h3[0] = h3[1];
            CHECK(EcDoRpc_RopSaveChangesMessage(session, session->ctx, &req, &repl, h3, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        }
        h3[0] = fh->handle; h3[1] = 0xFFFFFFFF;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_GetContentsTable; req.u.mapi_GetContentsTable.handle_idx = 1;
        req.u.mapi_GetContentsTable.TableFlags = TableFlags_Associated;
        CHECK(EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, h3, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        CHECK(mapi_handles_search(session->ctx->handles_ctx, h3[1], &th) == MAPI_E_SUCCESS &&
              mapi_handles_get_private_data(th, &to) == MAPI_E_SUCCESS && to);
        t = ((struct emsmdbp_object *) to)->object.table;
        t->prop_count = 2; t->properties = cols;
        CHECK(t->denominator >= 2);
        h3[0] = h3[1];
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SortTable;
        req.u.mapi_SortTable.lpSortCriteria.cSorts = 1; req.u.mapi_SortTable.lpSortCriteria.aSort = &byclass;
        CHECK(EcDoRpc_RopSortTable(session, session->ctx, &req, &repl, h3, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        for (i = 0; i < t->denominator; i++) {
            CHECK(openchangedb_table_get_property(session, session->ctx->oc_ctx, ((struct emsmdbp_object *) to)->backend_object,
                                                  PR_MESSAGE_CLASS_UNICODE, emsmdbp_table_row_position(t, i), false, &v) == MAPI_E_SUCCESS);
            cls = v;
            CHECK(!prev || strcasecmp(prev, cls) <= 0);
            prev = cls;
        }
        /* FindRow lands on the first configuration message */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_FindRow; req.u.mapi_FindRow.origin = BOOKMARK_BEGINNING;
        req.u.mapi_FindRow.res.rt = RES_PROPERTY; req.u.mapi_FindRow.res.res.resProperty.relop = RELOP_GT;
        req.u.mapi_FindRow.res.res.resProperty.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
        req.u.mapi_FindRow.res.res.resProperty.lpProp.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
        req.u.mapi_FindRow.res.res.resProperty.lpProp.value.lpszW = "IPM.Configuration.";
        CHECK(EcDoRpc_RopFindRow(session, session->ctx, &req, &repl, h3, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        CHECK(openchangedb_table_get_property(session, session->ctx->oc_ctx, ((struct emsmdbp_object *) to)->backend_object,
                                              PR_MESSAGE_CLASS_UNICODE, emsmdbp_table_row_position(t, t->numerator), false, &v) == MAPI_E_SUCCESS);
        CHECK(strcmp(v, "IPM.Configuration.Alpha") == 0);
    }

    /* A backend subfolder's FAI messages (a view of an IMAP subfolder): a hidden openchangedb folder of its
       own, created on the first one, never the subfolder's fid (that would make it an openchangedb folder). */
    {
        struct emsmdbp_object *sub;
        struct mapi_handles *sh;
        uint64_t subfid, smid, holder;
        uint32_t h5[3];
        void *v = NULL;
        CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &subfid) == MAPISTORE_SUCCESS);
        CHECK(mapi_handles_add(session->ctx->handles_ctx, 0, &sh) == MAPI_E_SUCCESS);
        CHECK((sub = emsmdbp_object_folder_init(sh, session->ctx, subfid, sent)) != NULL);
        sub->backend_object = &fai_root_marker;
        CHECK(mapi_handles_set_private_data(sh, sub) == MAPI_E_SUCCESS);
        CHECK(emsmdbp_is_mapistore(sub) && emsmdbp_fai_is_native(sub) && emsmdbp_fai_folder_id(session->ctx, sub, false) == 0);
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        h5[0] = sh->handle; h5[1] = h5[2] = 0xFFFFFFFF;
        req.opnum = op_MAPI_CreateMessage; req.handle_idx = 0;
        req.u.mapi_CreateMessage.handle_idx = 1; req.u.mapi_CreateMessage.CodePageId = 0x4e4;
        req.u.mapi_CreateMessage.FolderId = subfid; req.u.mapi_CreateMessage.AssociatedFlag = 1;
        CHECK(EcDoRpc_RopCreateMessage(session, session->ctx, &req, &repl, h5, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        smid = repl.u.mapi_CreateMessage.MessageId.MessageId;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SaveChangesMessage; req.handle_idx = 1;
        req.u.mapi_SaveChangesMessage.handle_idx = 1; req.u.mapi_SaveChangesMessage.SaveFlags = KeepOpenReadWrite;
        CHECK(EcDoRpc_RopSaveChangesMessage(session, session->ctx, &req, &repl, h5, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        holder = emsmdbp_fai_folder_id(session->ctx, sub, false);
        CHECK(holder && holder != subfid && holder != fid);
        CHECK(openchangedb_message_open(session, session->ctx->oc_ctx, "alice@example.invalid", smid, holder, &v, NULL) == MAPI_E_SUCCESS);
        CHECK(openchangedb_get_folder_property(session, session->ctx->oc_ctx, "alice@example.invalid", PR_ATTR_HIDDEN, holder, &v) == MAPI_E_SUCCESS &&
              *(uint8_t *) v);
        /* the subfolder's FAI table lists it, and it opens by ID */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        h5[0] = sh->handle; h5[1] = 0xFFFFFFFF;
        req.opnum = op_MAPI_GetContentsTable; req.handle_idx = 0;
        req.u.mapi_GetContentsTable.handle_idx = 1; req.u.mapi_GetContentsTable.TableFlags = TableFlags_Associated;
        CHECK(EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, h5, &size) == MAPI_E_SUCCESS);
        CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_GetContentsTable.RowCount == 1);
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        h5[0] = sh->handle; h5[1] = 0xFFFFFFFF;
        req.opnum = op_MAPI_OpenMessage; req.handle_idx = 0;
        req.u.mapi_OpenMessage.handle_idx = 1; req.u.mapi_OpenMessage.CodePageId = 0x4e4;
        req.u.mapi_OpenMessage.FolderId = subfid; req.u.mapi_OpenMessage.MessageId = smid;
        req.u.mapi_OpenMessage.OpenModeFlags = ReadOnly;
        CHECK(EcDoRpc_RopOpenMessage(session, session->ctx, &req, &repl, h5, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        /* deleted, and recorded on its holder for ICS */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        h5[0] = sh->handle;
        req.opnum = op_MAPI_DeleteMessages; req.handle_idx = 0;
        req.u.mapi_DeleteMessages.cn_ids = 1; req.u.mapi_DeleteMessages.message_ids = &smid;
        CHECK(EcDoRpc_RopDeleteMessages(session, session->ctx, &req, &repl, h5, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
        {
            struct UI8Array_r *gone = emsmdbp_native_messages_gone(session, session->ctx, holder);
            CHECK(gone && gone->cValues == 1 && gone->lpui8[0] == smid);
        }
        /* The view the subfolder shows (PR_FOLDER_XVIEWINFO_E) is a folder property the backend cannot
           store: kept on the holder, read back by GetProps; other properties still go to the backend. */
        {
            static uint8_t xview[24] = { 1, 2, 3 };
            struct SPropValue fp[2];
            struct SRow frow = { .cValues = 2, .lpProps = fp };
            enum MAPITAGS tags[2] = { PR_FOLDER_XVIEWINFO_E, PR_COMMENT_UNICODE };
            struct SPropTagArray want = { .cValues = 2, .aulPropTag = tags };
            enum MAPISTATUS *rv = NULL;
            void **dp;
            fp[0].ulPropTag = PR_FOLDER_XVIEWINFO_E; fp[0].value.bin.cb = sizeof xview; fp[0].value.bin.lpb = xview;
            fp[1].ulPropTag = PR_COMMENT_UNICODE; fp[1].value.lpszW = "backend's";
            CHECK(emsmdbp_object_set_properties(session->ctx, sub, &frow) == MAPI_E_SUCCESS);
            dp = emsmdbp_object_get_properties(session, session->ctx, sub, &want, &rv);
            CHECK(dp && rv[0] == MAPI_E_SUCCESS && ((struct Binary_r *) dp[0])->cb == sizeof xview &&
                  memcmp(((struct Binary_r *) dp[0])->lpb, xview, sizeof xview) == 0);
            CHECK(rv[1] == MAPI_E_NOT_FOUND);
        }
    }

    oc_emsmdb_disconnect(session);
    return 0;
}

/* Outlook's local free/busy and contact-link messages in native folders carry no public free/busy
   subject ("USER-/CN=RECIPIENTS/CN=name"): they must open all the same. */
static int test_native_message_without_freebusy_subject_opens(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *msg = NULL;
    void *created = NULL;
    uint64_t mid;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &mid) == MAPISTORE_SUCCESS);
    CHECK(openchangedb_message_create(session, session->ctx->oc_ctx, "alice@example.invalid", mid, first_fids[1], true, &created) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_save(session->ctx->oc_ctx, created, 0) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_message_open(session, session->ctx, mailbox, first_fids[1], mid, false, &msg, NULL) == MAPISTORE_SUCCESS && msg);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A view (IPM.Microsoft.FolderDesign.NamedView) carries its CLSID in a PT_CLSID property: it was dropped on save,
   and Outlook crashed opening the folder once a new OST downloaded the view without it */
static int test_view_clsid_kept(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct FlatUID_r clsid;
    struct SPropValue p[2];
    struct SRow row = { .cValues = 2, .lpProps = p };
    void *m = NULL, *reopened = NULL, *data = NULL;
    uint64_t mid;
    int i;
    for (i = 0; i < 16; i++) clsid.ab[i] = i ? 0xf0 - i : 0;	/* a 0 byte first: no string handling */
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true));
    CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, &mid) == MAPISTORE_SUCCESS);
    p[0].ulPropTag = PidTagMessageClass; p[0].value.lpszW = "IPM.Microsoft.FolderDesign.NamedView";
    p[1].ulPropTag = PROP_TAG(PT_CLSID, 0x6833); p[1].value.lpguid = &clsid;
    CHECK(openchangedb_message_create(session, session->ctx->oc_ctx, "alice@example.invalid", mid, first_fids[1], true, &m) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_set_properties(session, session->ctx->oc_ctx, m, &row) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_save(session->ctx->oc_ctx, m, 0) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_open(session, session->ctx->oc_ctx, "alice@example.invalid", mid, first_fids[1], &reopened, NULL) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_get_property(session, session->ctx->oc_ctx, reopened, PROP_TAG(PT_CLSID, 0x6833), &data) == MAPI_E_SUCCESS && data);
    CHECK(memcmp(((struct FlatUID_r *) data)->ab, clsid.ab, 16) == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A navigation pane link (Common Views) to a folder gone from the store is deleted, and recorded for ICS;
   a link to another folder and a FAI message of another class stay. */
static int native_link(oc_emsmdb_session *session, uint64_t cv, const char *cls, uint64_t target, uint64_t *midp)
{
    void *m = NULL;
    uint8_t eid[46] = { 0 };
    struct SPropValue p[2];
    struct SRow row = { .cValues = 2, .lpProps = p };
    int k;
    for (k = 0; k < 6; k++) eid[38 + k] = (target >> (16 + 8 * k)) & 0xff;
    p[0].ulPropTag = PidTagMessageClass; p[0].value.lpszW = cls;
    p[1].ulPropTag = PidTagWlinkEntryId; p[1].value.bin.cb = sizeof eid; p[1].value.bin.lpb = eid;
    CHECK(mapistore_indexing_get_new_folderID(session->ctx->mstore_ctx, midp) == MAPISTORE_SUCCESS);
    CHECK(openchangedb_message_create(session, session->ctx->oc_ctx, "alice@example.invalid", *midp, cv, true, &m) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_set_properties(session, session->ctx->oc_ctx, m, &row) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_save(session->ctx->oc_ctx, m, 0) == MAPI_E_SUCCESS);
    return 0;
}

/* A source key is 16 raw GUID bytes then the GLOBCNT: it was read as a string, so a replica GUID with a 0 byte left
   the GUID unread (CI failed 1 run in ~16 on the import move) */
static int test_source_key_guid_with_zero_byte(void)
{
    struct GUID replica;
    uint8_t key[22];
    uint64_t fmid = 0;
    CHECK(NT_STATUS_IS_OK(GUID_from_string("00112233-4455-6677-8899-aabbccddeeff", &replica)));
    source_key(key, &replica, 0x4c53090000000001ULL);
    CHECK(convertIdToFMID(&replica, key, sizeof key, &fmid) && fmid == 0x4c53090000000001ULL);
    key[0] ^= 1;
    CHECK(!convertIdToFMID(&replica, key, sizeof key, &fmid));
    return 0;
}

static int test_links_to_gone_folder_deleted(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t cv, gone_fid = 0x4c53090000000001ULL, live_fid = 0x4d53090000000001ULL, m_gone, m_live, m_other, count = 0;
    uint32_t n = 0;
    struct UI8Array_r *gone;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true));
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_COMMON_VIEWS, &cv) == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_message_count(session->ctx->oc_ctx, "alice@example.invalid", cv, &n, true) == MAPI_E_SUCCESS);
    count = n;
    CHECK(native_link(session, cv, "IPM.Microsoft.WunderBar.Link", gone_fid, &m_gone) == 0);
    CHECK(native_link(session, cv, "IPM.Microsoft.WunderBar.Link", live_fid, &m_live) == 0);
    CHECK(native_link(session, cv, "IPM.Microsoft.FolderDesign.NamedView", gone_fid, &m_other) == 0);
    emsmdbp_native_links_gone(session->ctx, &gone_fid, 1);
    CHECK(openchangedb_get_message_count(session->ctx->oc_ctx, "alice@example.invalid", cv, &n, true) == MAPI_E_SUCCESS);
    CHECK(n == count + 2);
    gone = emsmdbp_native_messages_gone(session, session->ctx, cv);
    CHECK(gone && gone->lpui8[gone->cValues - 1] == m_gone);
    CHECK(openchangedb_message_delete(session->ctx->oc_ctx, "alice@example.invalid", cv, m_live) == MAPI_E_SUCCESS);
    CHECK(openchangedb_message_delete(session->ctx->oc_ctx, "alice@example.invalid", cv, m_other) == MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A backend that cannot reach its store (Dovecot down) must not fail logon or drop folders. */
static bool store_down;
static enum mapistore_error flaky_list_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                                struct mapistore_contexts_list **list)
{
    *list = NULL;
    return store_down ? MAPISTORE_ERR_CONN_REFUSED : MAPISTORE_SUCCESS;
}

static int test_provision_store_down_keeps_folders(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t again[N_PROVISIONED + 1];
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "flaky"; fake.backend.description = "test"; fake.backend.namespace = "flaky://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = flaky_list_contexts;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    store_down = true;
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    store_down = false;
    if (provisioned_fids(session->ctx, again)) return 1;
    CHECK(memcmp(again, first_fids, sizeof again) == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* One private-mailbox RopLogon (MS-OXCSTOR 2.2.1.1.1) as Outlook sends it after Connect. */
static DATA_BLOB logon_request(TALLOC_CTX *mem_ctx, const char *essdn)
{
    struct mapi_request request = {0};
    struct RPC_HEADER_EXT header = { .Flags = RHEF_Last };
    struct ndr_push *rop = ndr_push_init_ctx(mem_ctx), *wire = ndr_push_init_ctx(mem_ctx);
    struct Logon_req logon = { .LogonFlags = LogonPrivate, .OpenFlags = USE_PER_MDB_REPLID_MAPPING | HOME_LOGON | TAKE_OWNERSHIP,
        .StoreState = 0, .EssDN = essdn };
    request.handles = talloc_array(mem_ctx, uint32_t, 1);
    request.mapi_req = talloc_zero_array(mem_ctx, struct EcDoRpc_MAPI_REQ, 2);
    if (!rop || !wire || !request.handles || !request.mapi_req ||
        ndr_push_Logon_req(rop, NDR_SCALARS, &logon) != NDR_ERR_SUCCESS) return data_blob_null;
    request.handles[0] = 0xFFFFFFFF;
    request.mapi_req[0].opnum = op_MAPI_Logon;
    request.mapi_req[0].u.mapi_Logon = logon;
    request.length = 2 + 3 + rop->offset;  /* RopSize + RopId/LogonId/OutputHandleIndex + body */
    request.mapi_len = request.length + 4;
    header.Size = header.SizeActual = request.mapi_len;
    if (ndr_push_RPC_HEADER_EXT(wire, NDR_SCALARS, &header) != NDR_ERR_SUCCESS ||
        ndr_push_mapi_request(wire, NDR_SCALARS, &request) != NDR_ERR_SUCCESS) return data_blob_null;
    return ndr_push_blob(wire);
}

/* Runs one RopLogon on a fresh session and returns its ROP error code (or 0xFFFFFFFF on transport failure). */
static uint32_t logon_as(const char *user, const char *dn, const char *essdn, uint64_t *inbox)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint8_t out[4096];
    size_t len;
    struct mapi2k7_response decoded = {0};
    struct ndr_pull *pull;
    DATA_BLOB in, blob;
    uint32_t code = 0xFFFFFFFF;
    if (connect_as(user, dn, &session, &name, &prefix) != MAPI_E_SUCCESS) return code;
    in = logon_request(session, essdn);
    if (in.length && oc_emsmdb_execute(session, 0, in.data, in.length, out, sizeof out, &len) == MAPI_E_SUCCESS) {
        blob = data_blob_const(out, len);
        pull = ndr_pull_init_blob(&blob, session);
        decoded.mapi_response = talloc_zero(session, struct mapi_response);
        if (pull && decoded.mapi_response &&
            ndr_pull_mapi2k7_response(pull, NDR_SCALARS | NDR_BUFFERS, &decoded) == NDR_ERR_SUCCESS &&
            decoded.mapi_response->mapi_repl) {
            code = decoded.mapi_response->mapi_repl[0].error_code;
            if (code == MAPI_E_SUCCESS && inbox)
                *inbox = decoded.mapi_response->mapi_repl[0].u.mapi_Logon.LogonType.store_mailbox.Inbox;
        }
    }
    if (code != MAPI_E_SUCCESS) fprintf(stderr, "RopLogon %s as %s: 0x%08x\n", essdn, user, code);
    oc_emsmdb_disconnect(session);
    return code;
}

static int test_logon_private_mailbox(void)
{
    uint64_t inbox = 0;
    CHECK(logon_as("alice@example.invalid", ORG_OU "alice-0001", ORG_OU "alice-0001", &inbox) == MAPI_E_SUCCESS);
    CHECK(inbox == first_fids[5]);
    return 0;
}

static int test_logon_other_users_dn(void)
{
    CHECK(logon_as("alice@example.invalid", ORG_OU "alice-0001", ORG_OU "bob-0002", NULL) == MAPI_E_NO_ACCESS);
    return 0;
}

static int test_connect_fails_closed(void)
{
    oc_emsmdb_session *session = NULL;
    const char *name, *prefix;
    fake_init = true;
    CHECK(oc_emsmdb_connect("user", "pw", "/o=example.invalid/cn=user", 0, 1252, 1033, 1033,
        &session, &name, &prefix) == MAPI_E_LOGON_FAILED);
    fake_init = false;
    CHECK(session == NULL && created == 1 && destroyed == 1);
    return 0;
}

/* The verified password reaches every mapistore backend at Connect and is forgotten once at Disconnect. */
static char cred_log[256];
static enum mapistore_error cred_set(const char *user, const char *pw)
{
    snprintf(cred_log + strlen(cred_log), sizeof cred_log - strlen(cred_log), "set %s %s;", user, pw);
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error cred_forget(const char *user)
{
    snprintf(cred_log + strlen(cred_log), sizeof cred_log - strlen(cred_log), "forget %s;", user);
    return MAPISTORE_SUCCESS;
}
static bool cred_refuse;
static enum mapistore_error cred_set_refusing(const char *user, const char *pw)
{
    return cred_refuse ? MAPISTORE_ERR_NO_MEMORY : MAPISTORE_SUCCESS;
}
static enum mapistore_error no_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                        struct mapistore_contexts_list **list)
{
    *list = NULL;
    return MAPISTORE_SUCCESS;
}

static int test_connect_passes_credentials(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "credfake"; fake.backend.description = "test"; fake.backend.namespace = "credfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = no_contexts;
    fake.backend.set_credentials = cred_set; fake.backend.forget_credentials = cred_forget;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "credfail"; fake.backend.description = "test"; fake.backend.namespace = "credfail://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = no_contexts;
    fake.backend.set_credentials = cred_set_refusing;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    session = (oc_emsmdb_session *)&session;
    CHECK(oc_emsmdb_connect("alice@example.invalid", NULL, ORG_OU "alice-0001", 0, 1252, 1033, 1033,
        &session, &name, &prefix) == MAPI_E_NO_ACCESS && session == NULL);
    CHECK(connect_as("nobody@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) != MAPI_E_SUCCESS);
    CHECK(cred_log[0] == '\0');
    /* A backend refusing undoes the ones already set: the connect fails and nothing stays behind. */
    cred_refuse = true;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) != MAPI_E_SUCCESS &&
        session == NULL);
    cred_refuse = false;
    CHECK(strcmp(cred_log, "set alice@example.invalid pw;forget alice@example.invalid;") == 0);
    cred_log[0] = '\0';
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(strcmp(cred_log, "set alice@example.invalid pw;") == 0);
    oc_emsmdb_disconnect(session);
    CHECK(strcmp(cred_log, "set alice@example.invalid pw;forget alice@example.invalid;") == 0);
    return 0;
}

static int test_execute(void)
{
    oc_emsmdb_session *session = talloc_zero(oc_root, oc_emsmdb_session);
    DATA_BLOB in = get_status_request(session);
    uint8_t out[32];
    size_t len;
    CHECK(session && in.length == 17);
    fake_init = true; session->ctx = talloc_steal(session, emsmdbp_init(NULL, "user", NULL)); fake_init = false;
    CHECK(session->ctx);

    /* test_execute_short_input */
    len = 99;
    CHECK(oc_emsmdb_execute(session, 0, in.data, 4, out, sizeof out, &len) == ecRpcFailed && len == 0);
    CHECK(oc_emsmdb_execute(session, 0, in.data, in.length, out, 4, &len) == ecRpcFailed && len == 0);
    CHECK(oc_emsmdb_execute(session, 0, in.data, in.length, out, sizeof out, NULL) == ecRpcFailed);

    /* test_execute_out_cap */
    memset(out, 0xEE, sizeof out);
    CHECK(oc_emsmdb_execute(session, 0, in.data, in.length, out, 16, &len) == ecBufferTooSmall && len == 0);
    CHECK(untouched(out, 0, sizeof out));
    CHECK(oc_emsmdb_execute(session, 0, in.data, in.length, out, 20, &len) == MAPI_E_SUCCESS && len == 20);
    CHECK(out[2] == RHEF_Last && untouched(out, 20, sizeof out));
    in.data[2] = 0; /* Missing last-frame flag. */
    CHECK(oc_emsmdb_execute(session, 0, in.data, in.length, out, sizeof out, &len) == ecRpcFormat && len == 0);

    oc_emsmdb_disconnect(session);
    CHECK(destroyed == 2);
    return 0;
}

/* M5: cached-mode Outlook reads the unread count from its hierarchy rows; a mapistore folder answers it. */
static enum mapistore_error trash_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                           struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "unreadfake://trash/");
    entry->name = talloc_strdup(entry, "Deleted Items");
    entry->main_folder = true;
    entry->role = MAPISTORE_DELETEDITEMS_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error unread_props(void *obj, TALLOC_CTX *mem, uint16_t n, enum MAPITAGS *tags,
                                         struct mapistore_property_data *d)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        d[i].data = NULL; d[i].error = MAPISTORE_ERR_NOT_FOUND;
        if (tags[i] == PidTagContentUnreadCount) {
            uint32_t *v = talloc(mem, uint32_t);
            if (v == NULL) return MAPISTORE_ERR_NO_MEMORY;
            *v = 7; d[i].data = v; d[i].error = MAPISTORE_SUCCESS;
        }
    }
    return MAPISTORE_SUCCESS;
}

static uint64_t deleted_mid;
static uint8_t deleted_flags;
static enum mapistore_error record_delete(void *folder, uint64_t mid, uint8_t flags)
{
    deleted_mid = mid; deleted_flags = flags;
    return mid == 0x1236000000000001ULL ? MAPISTORE_ERR_NOT_FOUND : MAPISTORE_SUCCESS;
}

/* RopDeleteMessages soft-deletes; RopHardDeleteMessages (Outlook online replacing an answered meeting) deletes for good. */
static int delete_messages(oc_emsmdb_session *session, struct mapi_handles *fh, uint8_t opnum, uint64_t mid)
{
    struct EcDoRpc_MAPI_REQ req = { .opnum = opnum };
    struct EcDoRpc_MAPI_REPL repl = {0};
    uint32_t handles[1] = { fh->handle };
    uint16_t size = 0;
    if (opnum == op_MAPI_HardDeleteMessages) {
        req.u.mapi_HardDeleteMessages.MessageIdCount = 1; req.u.mapi_HardDeleteMessages.MessageIds = &mid;
    } else {
        req.u.mapi_DeleteMessages.cn_ids = 1; req.u.mapi_DeleteMessages.message_ids = &mid;
    }
    deleted_mid = 0; deleted_flags = 0;
    CHECK(EcDoRpc_RopDeleteMessages(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && repl.opnum == opnum && deleted_mid == mid);
    return 0;
}

static uint64_t read_mids[4];
static uint8_t read_flags[4];
static int read_n;
static enum mapistore_error readfake_open(void *folder, TALLOC_CTX *mem, uint64_t mid, bool rw, void **msg)
{
    uint64_t *m;
    if (mid == 0x2223000000000001ULL) return MAPISTORE_ERR_NOT_FOUND;
    if (!(m = talloc(mem, uint64_t))) return MAPISTORE_ERR_NO_MEMORY;
    *m = mid; *msg = m;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error readfake_set_read(void *msg, uint8_t flags)
{
    if (read_n < 4) { read_mids[read_n] = *(uint64_t *)msg; read_flags[read_n++] = flags; }
    return MAPISTORE_SUCCESS;
}

/* RopSetReadFlags: Outlook online marks several messages read/unread at once; one gone message is a partial completion. */
static int set_read_flags(oc_emsmdb_session *session, struct mapi_handles *fh, uint8_t flags, uint64_t *mids, uint16_t n,
                          bool partial)
{
    struct EcDoRpc_MAPI_REQ req = { .opnum = op_MAPI_SetReadFlags };
    struct EcDoRpc_MAPI_REPL repl = {0};
    uint32_t handles[1] = { fh->handle };
    uint16_t size = 0;
    req.u.mapi_SetReadFlags.ReadFlags = flags;
    req.u.mapi_SetReadFlags.MessageIdCount = n; req.u.mapi_SetReadFlags.MessageIds = mids;
    read_n = 0;
    CHECK(EcDoRpc_RopSetReadFlags(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && repl.opnum == op_MAPI_SetReadFlags);
    CHECK(repl.u.mapi_SetReadFlags.PartialCompletion == partial && size == 7);
    return 0;
}

static int test_unread_count_from_backend(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *trash = NULL;
    struct mapi_handles *fh;
    enum MAPITAGS tag = PR_CONTENT_UNREAD;
    struct SPropTagArray props = { 1, &tag };
    enum MAPISTATUS *rv = NULL;
    void **v;
    uint64_t fid;
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "unreadfake"; fake.backend.description = "test"; fake.backend.namespace = "unreadfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = trash_contexts;
    fake.backend.create_context = fai_create_context; fake.context.get_root_folder = fai_root_folder;
    fake.properties.get_properties = unread_props;
    fake.folder.delete_message = record_delete;
    fake.folder.open_message = readfake_open; fake.message.set_read_flag = readfake_set_read;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_DELETED_ITEMS, &fid) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapi_handles_add(session->ctx->handles_ctx, 0, &fh) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_open_folder(fh, session->ctx, mailbox, fid, &trash) == MAPISTORE_SUCCESS);
    CHECK(emsmdbp_is_mapistore(trash));
    v = emsmdbp_object_get_properties(session, session->ctx, trash, &props, &rv);
    CHECK(v && rv && rv[0] == MAPI_E_SUCCESS && v[0] && *(uint32_t *) v[0] == 7);
    CHECK(mapi_handles_set_private_data(fh, trash) == MAPI_E_SUCCESS);
    if (delete_messages(session, fh, op_MAPI_DeleteMessages, 0x1234000000000001ULL)) return 1;
    CHECK(deleted_flags == MAPISTORE_SOFT_DELETE);
    if (delete_messages(session, fh, op_MAPI_HardDeleteMessages, 0x1235000000000001ULL)) return 1;
    CHECK(deleted_flags == MAPISTORE_PERMANENT_DELETE);
    {
        uint64_t mids[3] = { 0x2221000000000001ULL, 0x2222000000000001ULL, 0x2223000000000001ULL };
        if (set_read_flags(session, fh, CLEAR_READ_FLAG, mids, 2, false)) return 1;
        CHECK(read_n == 2 && read_mids[0] == mids[0] && read_mids[1] == mids[1]
              && read_flags[0] == CLEAR_READ_FLAG && read_flags[1] == CLEAR_READ_FLAG);
        if (set_read_flags(session, fh, 0, mids, 3, true)) return 1;
        CHECK(read_n == 2 && read_flags[0] == 0);
    }
    /* Outlook imports the delete of a sent message the server already dropped from the Outbox: a success (lab) */
    {
        struct emsmdbp_object *sync = emsmdbp_object_synccontext_init(trash, session->ctx, trash);
        struct mapi_handles *sh;
        struct Binary_r *key = NULL;
        struct SBinary_short skey;
        struct mapi_SPropValue dprop = { .ulPropTag = (PidTagSourceKey & 0xFFFF0000) | PT_MV_BINARY };
        struct EcDoRpc_MAPI_REQ req = { .opnum = op_MAPI_SyncImportDeletes };
        struct EcDoRpc_MAPI_REPL repl = {0};
        uint32_t handles[1];
        uint16_t size = 0;
        CHECK(sync && mapi_handles_add(session->ctx->handles_ctx, 0, &sh) == MAPI_E_SUCCESS);
        CHECK(mapi_handles_set_private_data(sh, sync) == MAPI_E_SUCCESS);
        CHECK(emsmdbp_source_key_from_fmid(session, session->ctx, "alice@example.invalid", 0x1236000000000001ULL, &key) == MAPISTORE_SUCCESS);
        skey.cb = key->cb; skey.lpb = key->lpb;
        dprop.value.MVbin.cValues = 1; dprop.value.MVbin.bin = &skey;
        req.u.mapi_SyncImportDeletes.PropertyValues.cValues = 1;
        req.u.mapi_SyncImportDeletes.PropertyValues.lpProps = &dprop;
        handles[0] = sh->handle;
        CHECK(EcDoRpc_RopSyncImportDeletes(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(deleted_mid == 0x1236000000000001ULL && repl.error_code == MAPI_E_SUCCESS);
    }
    oc_emsmdb_disconnect(session);
    return 0;
}

/* M5: cached-mode Outlook keeps a deep hierarchy table (TableFlags 0x84) open on the mailbox root;
   a changed folder reaches it as RopNotify TableModified on that table's handle. */
static enum MAPITAGS hier_columns[] = { PidTagFolderId, PidTagDisplayName, PidTagContentCount };

/* RopGetHierarchyTable on the mailbox root then RopSetColumns; returns the table handle or 0. */
static uint32_t open_hierarchy(oc_emsmdb_session *session, uint8_t flags)
{
    struct emsmdbp_object *mailbox;
    struct mapi_handles *mh, *th;
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    uint32_t handles[2];
    uint16_t size = 0;
    void *data;
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    if (!mailbox || mapi_handles_add(session->ctx->handles_ctx, 0, &mh) != MAPI_E_SUCCESS ||
        mapi_handles_set_private_data(mh, mailbox) != MAPI_E_SUCCESS) return 0;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = mh->handle; handles[1] = 0xFFFFFFFF;
    req.opnum = op_MAPI_GetHierarchyTable; req.handle_idx = 0;
    req.u.mapi_GetHierarchyTable.handle_idx = 1; req.u.mapi_GetHierarchyTable.TableFlags = flags;
    if (EcDoRpc_RopGetHierarchyTable(session, session->ctx, &req, &repl, handles, &size) != MAPI_E_SUCCESS ||
        repl.error_code != MAPI_E_SUCCESS) return 0;
    if (mapi_handles_search(session->ctx->handles_ctx, handles[1], &th) != MAPI_E_SUCCESS ||
        mapi_handles_get_private_data(th, &data) != MAPI_E_SUCCESS || !data) return 0;
    ((struct emsmdbp_object *) data)->object.table->prop_count = 3;
    ((struct emsmdbp_object *) data)->object.table->properties = hier_columns;
    return handles[1];
}

/* Execute(GetStatus) with a reply cap; returns the number of RopNotify replies (-1 on failure), the first in *note. */
static int execute_notifies_into(oc_emsmdb_session *session, struct EcDoRpc_MAPI_REPL *notes, int max);
static int execute_notifies(oc_emsmdb_session *session, size_t cap, struct EcDoRpc_MAPI_REPL *note)
{
    uint8_t out[4096];
    size_t len, i;
    struct mapi2k7_response decoded = {0};
    struct ndr_pull *pull;
    DATA_BLOB in = get_status_request(session), blob;
    int n = 0;
    if (!in.length || cap > sizeof out ||
        oc_emsmdb_execute(session, 0, in.data, in.length, out, cap, &len) != MAPI_E_SUCCESS) return -1;
    blob = data_blob_const(out, len);
    pull = ndr_pull_init_blob(&blob, session);
    decoded.mapi_response = talloc_zero(session, struct mapi_response);
    if (!pull || !decoded.mapi_response ||
        ndr_pull_mapi2k7_response(pull, NDR_SCALARS | NDR_BUFFERS, &decoded) != NDR_ERR_SUCCESS) return -1;
    for (i = 0; decoded.mapi_response->mapi_repl && decoded.mapi_response->mapi_repl[i].opnum; i++) {
        if (decoded.mapi_response->mapi_repl[i].opnum != op_MAPI_Notify) continue;
        if (n++ == 0 && note) *note = decoded.mapi_response->mapi_repl[i];
    }
    return n;
}

/* Every RopNotify of one Execute, in order (at most max kept). */
static int execute_notifies_into(oc_emsmdb_session *session, struct EcDoRpc_MAPI_REPL *notes, int max)
{
    uint8_t out[4096];
    size_t len, i;
    struct mapi2k7_response decoded = {0};
    struct ndr_pull *pull;
    DATA_BLOB in = get_status_request(session), blob;
    int n = 0;
    if (!in.length || oc_emsmdb_execute(session, 0, in.data, in.length, out, sizeof out, &len) != MAPI_E_SUCCESS) return -1;
    blob = data_blob_const(out, len);
    pull = ndr_pull_init_blob(&blob, session);
    decoded.mapi_response = talloc_zero(session, struct mapi_response);
    if (!pull || !decoded.mapi_response ||
        ndr_pull_mapi2k7_response(pull, NDR_SCALARS | NDR_BUFFERS, &decoded) != NDR_ERR_SUCCESS) return -1;
    for (i = 0; decoded.mapi_response->mapi_repl && decoded.mapi_response->mapi_repl[i].opnum; i++) {
        if (decoded.mapi_response->mapi_repl[i].opnum != op_MAPI_Notify) continue;
        if (n < max) notes[n] = decoded.mapi_response->mapi_repl[i];
        n++;
    }
    return n;
}

static int test_notify_row_modified(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct EcDoRpc_MAPI_REPL note;
    struct HierarchyRowModifiedNotification *row;
    uint32_t table;
    uint64_t fid;
    const uint8_t *p;
    static const uint8_t inbox_utf16[] = { 'I', 0, 'n', 0, 'b', 0, 'o', 0, 'x', 0, 0, 0 };
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK((table = open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications)) != 0);
    CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 1);
    CHECK(emsmdbp_notify_pending(session->ctx));
    CHECK(execute_notifies(session, 4096, &note) == 1);
    CHECK(!emsmdbp_notify_pending(session->ctx));
    CHECK(note.u.mapi_Notify.NotificationHandle == table);
    CHECK(note.u.mapi_Notify.NotificationType == fnevTableModified);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.TableEvent == TABLE_ROW_MODIFIED);
    row = &note.u.mapi_Notify.NotificationData.HierarchyTableChange.HierarchyTableChangeUnion.HierarchyRowModifiedNotification;
    CHECK(row->FID == first_fids[5]);
    /* PropertyRow: StandardPropertyRow (0) or FlaggedPropertyRow (1, one flag byte per column), FolderId first. */
    p = row->Columns.data;
    CHECK(row->Columns.length == row->ColumnSize && row->ColumnSize > 9 && p[0] <= 1);
    p += p[0] == 1 ? 2 : 1;
    memcpy(&fid, p, 8);
    CHECK(fid == first_fids[5]);
    CHECK(memmem(row->Columns.data, row->Columns.length, inbox_utf16, sizeof inbox_utf16) != NULL);
    /* A deleted folder only names its FID. */
    CHECK(emsmdbp_notify_folder_changed(session->ctx, 0x7777000000000001ULL, EMSMDBP_FOLDER_DELETED) == 1);
    CHECK(execute_notifies(session, 4096, &note) == 1);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.TableEvent == TABLE_ROW_DELETED);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.HierarchyTableChangeUnion.HierarchyRowDeletedNotification.FID
          == 0x7777000000000001ULL);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Online Outlook keeps its folder views (contents tables) open: a changed folder tells them TABLE_CHANGED and
   Outlook reads them again; a stale calendar view stayed otherwise (lab). Hierarchy tables do not hear of it. */
static int test_notify_contents_changed(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct EcDoRpc_MAPI_REPL note;
    struct mapi_handles *th;
    uint32_t table;
    void *data;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK((table = open_hierarchy(session, 0)) != 0);	/* not deep: not tracked as a hierarchy table */
    CHECK(mapi_handles_search(session->ctx->handles_ctx, table, &th) == MAPI_E_SUCCESS &&
          mapi_handles_get_private_data(th, &data) == MAPI_E_SUCCESS && data);
    emsmdbp_notify_track_contents(session->ctx, data, table, 0, first_fids[5]);
    CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 0);
    CHECK(emsmdbp_notify_contents_changed(session->ctx, first_fids[4]) == 0);
    CHECK(emsmdbp_notify_contents_changed(session->ctx, first_fids[5]) == 1);
    CHECK(emsmdbp_notify_contents_changed(session->ctx, first_fids[5]) == 1);	/* replaces the queued one */
    CHECK(execute_notifies(session, 4096, &note) == 1);
    CHECK(note.u.mapi_Notify.NotificationHandle == table);
    CHECK(note.u.mapi_Notify.NotificationType == (fnevTableModified | 0x8000));
    CHECK(note.u.mapi_Notify.NotificationData.ContentsTableChange.TableEvent == TABLE_CHANGED);
    CHECK(mapi_handles_delete(session->ctx->handles_ctx, table) == MAPI_E_SUCCESS);	/* released: untracked */
    CHECK(emsmdbp_notify_contents_changed(session->ctx, first_fids[5]) == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* A backend's contents table is the backend's snapshot: after a change Outlook online reads it again on TABLE_CHANGED
   and got the old rows (lab: a meeting answered in the calendar view left it empty, the row of the old MID unreadable
   failed the whole read). The notice now has the backend apply the view's restriction again and counts the rows anew. */
static int rl_marker, rl_rows, rl_restricts, rl_same_restriction;
static enum mapistore_error rl_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                        struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "rlfake://notes/");
    entry->name = talloc_strdup(entry, "Notes");
    entry->main_folder = true;
    entry->role = MAPISTORE_NOTES_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error rl_open_table(void *folder, TALLOC_CTX *mem, enum mapistore_table_type type, uint32_t h,
                                          void **table, uint32_t *count)
{ *table = &rl_marker; *count = rl_rows; return MAPISTORE_SUCCESS; }
static int rl_stale = -1;
static bool fake_stale_sticks;  /* a row whose item another open of the folder replaced, until the table is rebuilt */
static enum mapistore_error rl_set_restrictions(void *table, struct mapi_SRestriction *res, uint8_t *status)
{
    rl_restricts++;
    if (!fake_stale_sticks) rl_stale = -1;
    rl_same_restriction = res && res->rt == RES_PROPERTY && res->res.resProperty.ulPropTag == PR_MESSAGE_CLASS_UNICODE &&
                          !strcmp(res->res.resProperty.lpProp.value.lpszW, "IPM.StickyNote");
    if (status) *status = 0;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error rl_get_row_count(void *table, enum mapistore_query_type type, uint32_t *count)
{ *count = rl_rows; return MAPISTORE_SUCCESS; }
static enum MAPITAGS rl_columns[8];
static uint16_t rl_ncolumns;
static enum mapistore_error rl_set_columns(void *table, uint16_t count, enum MAPITAGS *columns)
{
    if (count > 8) return MAPISTORE_ERR_INVALID_PARAMETER;
    memcpy(rl_columns, columns, count * sizeof *columns);
    rl_ncolumns = count;
    return MAPISTORE_SUCCESS;
}
#define RL_MID(row) ((((uint64_t) (row) + 0x10) << 16) | 1)
static uint64_t rl_mid[8];        /* a row's MID when set, else RL_MID(row) */
static const char *rl_subject[8]; /* a row's subject when set, else "Nota" */
static enum mapistore_error rl_get_row(void *table, TALLOC_CTX *mem, enum mapistore_query_type type, uint32_t row,
                                       struct mapistore_property_data **data)
{
    uint16_t i, n = rl_ncolumns ? rl_ncolumns : 1;
    if (row >= (uint32_t) rl_rows || (int) row == rl_stale) return MAPISTORE_ERR_NOT_FOUND;
    *data = talloc_zero_array(mem, struct mapistore_property_data, n);
    if (*data == NULL) return MAPISTORE_ERR_NO_MEMORY;
    for (i = 0; i < n; i++) {
        uint64_t mid = row < 8 && rl_mid[row] ? rl_mid[row] : RL_MID(row);
        enum MAPITAGS tag = rl_ncolumns ? rl_columns[i] : PidTagSubject;
        (*data)[i].data = tag == PidTagSubject ? (void *) talloc_strdup(mem, row < 8 && rl_subject[row] ? rl_subject[row] : "Nota")
                          : tag == PidTagMid ? talloc_memdup(mem, &mid, sizeof mid) : NULL;
        (*data)[i].error = (*data)[i].data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
    }
    return MAPISTORE_SUCCESS;
}

static int test_notify_contents_reloads_backend_table(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *notes = NULL, *to;
    struct mapi_handles *fh, *th;
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    uint32_t handles[2];
    uint16_t size = 0;
    uint64_t ipm, fid;
    void *td;

    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "rlfake"; fake.backend.description = "test"; fake.backend.namespace = "rlfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = rl_contexts;
    fake.backend.create_context = fai_create_context; fake.context.get_root_folder = fai_root_folder;
    fake.folder.open_table = rl_open_table; fake.table.set_restrictions = rl_set_restrictions;
    fake.table.get_row_count = rl_get_row_count; fake.table.get_row = rl_get_row; fake.table.set_columns = rl_set_columns;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_TOP_INFORMATION_STORE, &ipm) == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, "alice@example.invalid", ipm, "Notes", &fid) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapi_handles_add(session->ctx->handles_ctx, 0, &fh) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_open_folder(fh, session->ctx, mailbox, fid, &notes) == MAPISTORE_SUCCESS && emsmdbp_is_mapistore(notes));
    CHECK(mapi_handles_set_private_data(fh, notes) == MAPI_E_SUCCESS);

    /* the view: a tracked contents table, restricted */
    rl_rows = 2;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = fh->handle; handles[1] = 0xFFFFFFFF;
    req.opnum = op_MAPI_GetContentsTable; req.handle_idx = 0; req.u.mapi_GetContentsTable.handle_idx = 1;
    CHECK(EcDoRpc_RopGetContentsTable(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && repl.u.mapi_GetContentsTable.RowCount == 2);
    CHECK(mapi_handles_search(session->ctx->handles_ctx, handles[1], &th) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_get_private_data(th, &td) == MAPI_E_SUCCESS && (to = td));
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = handles[1];
    req.opnum = op_MAPI_Restrict; req.handle_idx = 0;
    req.u.mapi_Restrict.restrictions.rt = RES_PROPERTY;
    req.u.mapi_Restrict.restrictions.res.resProperty.relop = RELOP_EQ;
    req.u.mapi_Restrict.restrictions.res.resProperty.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
    req.u.mapi_Restrict.restrictions.res.resProperty.lpProp.ulPropTag = PR_MESSAGE_CLASS_UNICODE;
    req.u.mapi_Restrict.restrictions.res.resProperty.lpProp.value.lpszW = talloc_strdup(session, "IPM.StickyNote");
    CHECK(EcDoRpc_RopRestrict(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS && rl_restricts == 1 && rl_same_restriction && to->object.table->denominator == 2);
    /* the request's memory goes with the ROP: the table keeps its own copy */
    talloc_free(discard_const_p(char, req.u.mapi_Restrict.restrictions.res.resProperty.lpProp.value.lpszW));
    to->object.table->numerator = 2;

    /* the folder changes: one more row; the notice reapplies the same restriction and recounts */
    rl_rows = 3;
    rl_same_restriction = 0;
    CHECK(emsmdbp_notify_contents_changed(session->ctx, fid) == 1);
    CHECK(rl_restricts == 2 && rl_same_restriction);
    CHECK(to->object.table->denominator == 3 && to->object.table->numerator == 0);

    /* another open of the folder replaced row 1's item before any notice: the read rebuilds the table and reads it all
       (lab: the calendar view went empty, row 8 of 18 unreadable dropped every row) */
    to->object.table->prop_count = 1;
    to->object.table->properties = talloc_array(to->object.table, enum MAPITAGS, 1);
    CHECK(to->object.table->properties);
    to->object.table->properties[0] = PidTagSubject;
    rl_rows = 4;
    rl_stale = 1;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_QueryRows; req.u.mapi_QueryRows.ForwardRead = 1; req.u.mapi_QueryRows.RowCount = 10;
    CHECK(EcDoRpc_RopQueryRows(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
    CHECK(repl.u.mapi_QueryRows.RowCount == 4 && rl_restricts == 3 && rl_same_restriction);
    CHECK(to->object.table->denominator == 4 && to->object.table->numerator == 4);
    /* a row still unreadable after the rebuild: no second rebuild, nothing read */
    to->object.table->numerator = 0;
    rl_stale = 2;
    fake_stale_sticks = true;
    memset(&repl, 0, sizeof repl);
    CHECK(EcDoRpc_RopQueryRows(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.u.mapi_QueryRows.RowCount == 0 && rl_restricts == 4);
    fake_stale_sticks = false;

    /* a view without PidTagMid among its columns: the backend is asked for it after them and the row's instance is
       its MID, not its position (Outlook's online calendar lost and kept rows that changed place, lab 2026-12-04) */
    {
        enum MAPITAGS cols[] = { PidTagSubject, PidTagInstID, PidTagInstanceKey };
        enum MAPISTATUS *rv = NULL;
        void **row;
        struct Binary_r *key;
        uint64_t mid = RL_MID(2);
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SetColumns; req.u.mapi_SetColumns.prop_count = 3; req.u.mapi_SetColumns.properties = cols;
        CHECK(EcDoRpc_RopSetColumns(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(rl_ncolumns == 4 && rl_columns[3] == PidTagMid && to->object.table->prop_count == 3);
        rl_stale = -1;
        row = emsmdbp_object_table_get_row_props(session, session->ctx, to, 2, MAPISTORE_PREFILTERED_QUERY, &rv);
        CHECK(row && rv[0] == MAPI_E_SUCCESS && !strcmp(row[0], "Nota"));
        CHECK(rv[1] == MAPI_E_SUCCESS && *(uint64_t *) row[1] == mid);
        CHECK(rv[2] == MAPI_E_SUCCESS && (key = row[2]) && key->cb == 8 && !memcmp(key->lpb, &mid, 8));
        /* the client's own PidTagMid: nothing added */
        cols[1] = PidTagMid;
        CHECK(EcDoRpc_RopSetColumns(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(rl_ncolumns == 3 && !to->object.table->hidden_id);
    }

    /* an open view is told row by row: Outlook online read the rows again on TABLE_CHANGED and did not redraw them
       (lab, 2026-12-04). Rows A B C read; then B is gone, C renamed, D new after C, A as it was. */
    {
        enum MAPITAGS cols[] = { PidTagSubject, PidTagInstID };
        struct EcDoRpc_MAPI_REPL notes[8];
        struct ContentsTableChange *c;
        int n;
        CHECK(execute_notifies(session, 4096, NULL) >= 0);	/* drained */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SetColumns; req.u.mapi_SetColumns.prop_count = 2; req.u.mapi_SetColumns.properties = cols;
        CHECK(EcDoRpc_RopSetColumns(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        rl_rows = 3; rl_stale = -1;
        to->object.table->numerator = 0;
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_QueryRows; req.u.mapi_QueryRows.ForwardRead = 1; req.u.mapi_QueryRows.RowCount = 10;
        CHECK(EcDoRpc_RopQueryRows(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(repl.u.mapi_QueryRows.RowCount == 3 && to->object.table->seen_ok && to->object.table->nseen == 3);
        rl_mid[1] = RL_MID(2); rl_subject[1] = "Renomeada";
        rl_mid[2] = RL_MID(7);
        CHECK(emsmdbp_notify_contents_changed(session->ctx, fid) == 3);
        CHECK((n = execute_notifies_into(session, notes, 8)) == 3);
        c = &notes[0].u.mapi_Notify.NotificationData.ContentsTableChange;
        CHECK(notes[0].u.mapi_Notify.NotificationType == (fnevTableModified | 0x8000) && c->TableEvent == TABLE_ROW_DELETED);
        CHECK(c->ContentsTableChangeUnion.ContentsRowDeletedNotification.MID == RL_MID(1) &&
              c->ContentsTableChangeUnion.ContentsRowDeletedNotification.FID == fid);
        c = &notes[1].u.mapi_Notify.NotificationData.ContentsTableChange;
        CHECK(c->TableEvent == TABLE_ROW_MODIFIED && c->ContentsTableChangeUnion.ContentsRowModifiedNotification.MID == RL_MID(2));
        CHECK(c->ContentsTableChangeUnion.ContentsRowModifiedNotification.InsertAfterMID == RL_MID(0));
        CHECK(c->ContentsTableChangeUnion.ContentsRowModifiedNotification.Columns.length > 20 &&
              memmem(c->ContentsTableChangeUnion.ContentsRowModifiedNotification.Columns.data,
                     c->ContentsTableChangeUnion.ContentsRowModifiedNotification.Columns.length, "R\0e\0n\0", 6));
        c = &notes[2].u.mapi_Notify.NotificationData.ContentsTableChange;
        CHECK(c->TableEvent == TABLE_ROW_ADDED && c->ContentsTableChangeUnion.ContentsRowAddedNotification.MID == RL_MID(7));
        CHECK(c->ContentsTableChangeUnion.ContentsRowAddedNotification.InsertAfterMID == RL_MID(2) &&
              c->ContentsTableChangeUnion.ContentsRowAddedNotification.InsertAfterFID == fid);
        /* nothing changed since: nothing told */
        CHECK(emsmdbp_notify_contents_changed(session->ctx, fid) == 0);
        /* rows not kept (a new SetColumns, no read since): the whole table */
        memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
        req.opnum = op_MAPI_SetColumns; req.u.mapi_SetColumns.prop_count = 2; req.u.mapi_SetColumns.properties = cols;
        CHECK(EcDoRpc_RopSetColumns(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
        CHECK(!to->object.table->seen_ok);
        CHECK(emsmdbp_notify_contents_changed(session->ctx, fid) == 1);
        CHECK(execute_notifies_into(session, notes, 8) == 1 &&
              notes[0].u.mapi_Notify.NotificationData.ContentsTableChange.TableEvent == TABLE_CHANGED);
        memset(rl_mid, 0, sizeof rl_mid); memset(rl_subject, 0, sizeof rl_subject);
    }
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Calendar Properties > OK in Outlook ended in "An error occurred when setting schedule permissions": the free/busy
   folder is an openchangedb folder and ModifyPermissions on it failed (lab, 2026-12-04). */
static int test_modify_permissions_openchangedb_folder(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *folder = NULL;
    struct mapi_handles *fh, *mh;
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    uint32_t handles[1];
    uint16_t size = 0;
    uint64_t fid;

    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_TOP_INFORMATION_STORE, &fid) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapi_handles_add(session->ctx->handles_ctx, 0, &mh) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_add(session->ctx->handles_ctx, 0, &fh) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_open_folder(fh, session->ctx, mailbox, fid, &folder) == MAPISTORE_SUCCESS && !emsmdbp_is_mapistore(folder));
    CHECK(mapi_handles_set_private_data(fh, folder) == MAPI_E_SUCCESS);
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    handles[0] = fh->handle;
    req.opnum = op_MAPI_ModifyPermissions; req.handle_idx = 0;
    CHECK(EcDoRpc_RopModifyPermissions(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.error_code == MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Online mode moves table cursors (RopSeekRow, backward RopQueryRows): the end is after the last row, a backward
   read returns the rows before the cursor, and an empty table keeps its cursor at 0 (was 0xFFFFFFFF). */
static int seek(oc_emsmdb_session *session, uint32_t table, uint8_t origin, int32_t offset, struct SeekRow_repl *out)
{
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    uint32_t handles[1] = { table };
    uint16_t size = 0;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_SeekRow; req.u.mapi_SeekRow.origin = origin; req.u.mapi_SeekRow.offset = offset;
    req.u.mapi_SeekRow.WantRowMovedCount = 1;
    CHECK(EcDoRpc_RopSeekRow(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
    *out = repl.u.mapi_SeekRow;
    return 0;
}

static int query(oc_emsmdb_session *session, uint32_t table, bool forward, uint16_t count, uint16_t *got)
{
    struct EcDoRpc_MAPI_REQ req;
    struct EcDoRpc_MAPI_REPL repl;
    uint32_t handles[1] = { table };
    uint16_t size = 0;
    memset(&req, 0, sizeof req); memset(&repl, 0, sizeof repl);
    req.opnum = op_MAPI_QueryRows; req.u.mapi_QueryRows.ForwardRead = forward; req.u.mapi_QueryRows.RowCount = count;
    CHECK(EcDoRpc_RopQueryRows(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS && repl.error_code == MAPI_E_SUCCESS);
    *got = repl.u.mapi_QueryRows.RowCount;
    return 0;
}

static int test_table_cursor_end_and_backward(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object_table *t;
    struct mapi_handles *th;
    struct SeekRow_repl sr;
    uint32_t table, d;
    uint16_t got;
    void *data;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK((table = open_hierarchy(session, 0)) != 0);
    CHECK(mapi_handles_search(session->ctx->handles_ctx, table, &th) == MAPI_E_SUCCESS &&
          mapi_handles_get_private_data(th, &data) == MAPI_E_SUCCESS && data);
    t = ((struct emsmdbp_object *) data)->object.table;
    CHECK((d = t->denominator) >= 2);
    if (seek(session, table, BOOKMARK_END, 0, &sr)) return 1;
    CHECK(t->numerator == d && !sr.HasSoughtLess && sr.RowsSought == (int32_t) d);
    if (query(session, table, false, 2, &got)) return 1;
    CHECK(got == 2 && t->numerator == d - 2);
    if (query(session, table, false, 0xFFFF, &got)) return 1;
    CHECK(got == d - 2 && t->numerator == 0);
    if (seek(session, table, BOOKMARK_END, 5, &sr)) return 1;
    CHECK(t->numerator == d && sr.HasSoughtLess);
    if (query(session, table, true, 1, &got)) return 1;
    CHECK(got == 0 && t->numerator == d);
    /* empty */
    t->denominator = 0; t->numerator = 0;
    if (seek(session, table, BOOKMARK_END, 0, &sr)) return 1;
    CHECK(t->numerator == 0);
    if (query(session, table, false, 10, &got)) return 1;
    CHECK(got == 0 && t->numerator == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Backend table rows (IMAP, DAV) carry no instance: Outlook's online views key their rows on PidTagInstID and
   PidTagInstanceNum (an empty list, then a crash, on the lab without them). */
static int test_table_instance_props(void)
{
    enum MAPITAGS cols[] = { PidTagMid, PidTagInstID, PidTagInstanceNum, PidTagInstanceKey, PidTagSubject };
    struct emsmdbp_object_table t = { .ulType = MAPISTORE_MESSAGE_TABLE, .prop_count = 5, .properties = cols };
    uint64_t mid = 0x1234000000000001ULL;
    void *data[5] = { &mid, NULL, NULL, NULL, NULL };
    enum MAPISTATUS rv[5] = { MAPI_E_SUCCESS, MAPI_E_NOT_FOUND, MAPI_E_NOT_FOUND, MAPI_E_NOT_FOUND, MAPI_E_NOT_FOUND };
    TALLOC_CTX *mem = talloc_new(NULL);
    struct Binary_r *key;

    emsmdbp_table_instance_props(mem, data, rv, &t, 7, NULL);
    CHECK(rv[1] == MAPI_E_SUCCESS && *(uint64_t *) data[1] == mid);
    CHECK(rv[2] == MAPI_E_SUCCESS && *(uint32_t *) data[2] == 0);
    CHECK(rv[3] == MAPI_E_SUCCESS && (key = data[3]) && key->cb == 8 && !memcmp(key->lpb, &mid, 8));
    CHECK(rv[4] == MAPI_E_NOT_FOUND && data[4] == NULL);	/* others untouched */
    /* no MID among the columns: the row's position, unique in the table */
    rv[0] = MAPI_E_NOT_FOUND; data[0] = NULL; rv[1] = MAPI_E_NOT_FOUND; data[1] = NULL;
    emsmdbp_table_instance_props(mem, data, rv, &t, 7, NULL);
    CHECK(rv[1] == MAPI_E_SUCCESS && *(uint64_t *) data[1] == 8);
    CHECK(rv[0] == MAPI_E_NOT_FOUND);	/* a message row's MID is the backend's */
    /* an attachment row answers PidTagMid: Outlook online opens no exception of a series without it */
    t.ulType = MAPISTORE_ATTACHMENT_TABLE;
    rv[0] = MAPI_E_NOT_FOUND; data[0] = NULL;
    emsmdbp_table_instance_props(mem, data, rv, &t, 1, NULL);
    CHECK(rv[0] == MAPI_E_SUCCESS && *(uint64_t *) data[0] == 2);
    talloc_free(mem);
    return 0;
}

/* An exception's embedded message with a subject: the reply's computed size is the bytes it takes on the wire
   (a smaller one failed the whole request: Outlook "cannot save to this folder" on a series' new pattern) */
static int test_open_embedded_reply_size(void)
{
    struct EcDoRpc_MAPI_REPL repl = { .opnum = op_MAPI_OpenEmbeddedMessage };
    struct OpenEmbeddedMessage_repl *r = &repl.u.mapi_OpenEmbeddedMessage;
    struct ndr_push *push = ndr_push_init_ctx(NULL);

    CHECK(push);
    ndr_set_flags(&push->flags, LIBNDR_FLAG_NOALIGN);
    r->MessageId = 0x1234000000000001ULL;
    r->SubjectPrefix.StringType = StringType_EMPTY;
    r->NormalizedSubject.StringType = StringType_UNICODE;
    r->NormalizedSubject.String.lpszW = "Weekly sync exception";
    CHECK(ndr_push_EcDoRpc_MAPI_REPL(push, NDR_SCALARS, &repl) == NDR_ERR_SUCCESS);
    CHECK(push->offset == libmapiserver_RopOpenEmbeddedMessage_size(&repl));
    talloc_free(push);
    return 0;
}

/* DeleteAttach on no message: an error in the reply (the default size), never a failed request */
static int test_delete_attach_without_message(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct EcDoRpc_MAPI_REQ req = { .opnum = op_MAPI_DeleteAttach, .handle_idx = 0 };
    struct EcDoRpc_MAPI_REPL repl = {0};
    uint32_t handles[1] = { 0xDEAD };
    uint16_t size = 0;

    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(EcDoRpc_RopDeleteAttach(session, session->ctx, &req, &repl, handles, &size) == MAPI_E_SUCCESS);
    CHECK(repl.opnum == op_MAPI_DeleteAttach && repl.error_code == MAPI_E_INVALID_OBJECT);
    CHECK(size == libmapiserver_RopDeleteAttach_size(&repl) && size > 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_notify_without_table(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 0);
    /* Tables that asked for no notifications, or are not deep, are not Outlook's sync trigger. */
    CHECK(open_hierarchy(session, TableFlags_Depth | TableFlags_NoNotifications) != 0);
    CHECK(open_hierarchy(session, 0) != 0);
    CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 0);
    CHECK(!emsmdbp_notify_pending(session->ctx));
    CHECK(execute_notifies(session, 4096, NULL) == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_notify_after_table_release(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint32_t table;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK((table = open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications)) != 0);
    CHECK(mapi_handles_delete(session->ctx->handles_ctx, table) == MAPI_E_SUCCESS);  /* RopRelease */
    CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 0);
    /* A session that ends with rows still queued frees them with its tables, in whatever order. */
    CHECK(open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications) != 0);
    CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 1);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* What does not fit in one Execute reply waits for the next; a folder changed again is queued once. */
static int test_notify_overflow_kept(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    size_t i;
    int total = 0, n, rounds = 0;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications) != 0);
    for (i = 1; i <= N_PROVISIONED; i++)
        CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[i], EMSMDBP_FOLDER_MODIFIED) == 1);
    for (i = 0; i < 50; i++)
        CHECK(emsmdbp_notify_folder_changed(session->ctx, first_fids[5], EMSMDBP_FOLDER_MODIFIED) == 1);
    while ((n = execute_notifies(session, 160, NULL)) > 0) { total += n; rounds++; CHECK(rounds < 50); }
    CHECK(n == 0 && total == (int) N_PROVISIONED && rounds > 1);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* IMAP names mailboxes in modified UTF-7; the backend's URIs keep that form, %-encoding the rest. */
static int test_fid_for_mailbox_utf7(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t fid = 0;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(sync_issues != 0);
    CHECK(openchangedb_set_mapistoreURI(session->ctx->oc_ctx, session->ctx->username, sync_issues,
        "imap://alice%40example.invalid/Lixo%20Eletr&APQ-nico/") == MAPI_E_SUCCESS);
    CHECK(emsmdbp_fid_for_mailbox(session->ctx, "Lixo Eletr&APQ-nico", '/', &fid) == MAPI_E_SUCCESS && fid == sync_issues);
    CHECK(openchangedb_set_mapistoreURI(session->ctx->oc_ctx, session->ctx->username, sync_issues,
        "imap://alice%40example.invalid/INBOX/Lixo%20Eletr&APQ-nico/") == MAPI_E_SUCCESS);
    CHECK(emsmdbp_fid_for_mailbox(session->ctx, "INBOX.Lixo Eletr&APQ-nico", '.', &fid) == MAPI_E_SUCCESS && fid == sync_issues);
    CHECK(emsmdbp_fid_for_mailbox(session->ctx, "Nowhere", '/', &fid) == MAPI_E_NOT_FOUND);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* M5 FFI: mapihttpd's IMAP watcher reports a mailbox by name; the session learns whether rows are queued. */
static int test_ffi_folder_changed(void)
{
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint32_t pending = 7;
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(strcmp(oc_emsmdb_username(session), "alice@example.invalid") == 0 && oc_emsmdb_username(NULL) == NULL);
    CHECK(open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications) != 0);
    CHECK(sync_issues != 0);
    CHECK(openchangedb_set_mapistoreURI(session->ctx->oc_ctx, session->ctx->username, sync_issues,
        "imap://alice%40example.invalid/INBOX/Lixo%20Eletr&APQ-nico/") == MAPI_E_SUCCESS);
    CHECK(oc_emsmdb_folder_changed(session, "Nowhere", '.', 0, &pending) == MAPI_E_SUCCESS && pending == 7);
    CHECK(oc_emsmdb_folder_changed(session, "INBOX.Lixo Eletr&APQ-nico", '.', 3, &pending) == MAPI_E_INVALID_PARAMETER);
    CHECK(oc_emsmdb_folder_changed(NULL, "INBOX", '.', 0, &pending) == MAPI_E_INVALID_PARAMETER);
    CHECK(oc_emsmdb_folder_changed(session, "INBOX.Lixo Eletr&APQ-nico", '.', 2, &pending) == MAPI_E_SUCCESS && pending == 1);
    CHECK(execute_notifies(session, 4096, NULL) == 1);
    pending = 7;
    CHECK(oc_emsmdb_folder_changed(session, "Nowhere", '.', 0, &pending) == MAPI_E_SUCCESS && pending == 7);
    oc_emsmdb_disconnect(session);
    return 0;
}

static int test_ffi_watch_params(const char *conf)
{
    char *pw = talloc_asprintf(oc_root, "%s.imap-master.pw", conf);
    char *host = NULL, *user = NULL, *password = NULL;
    uint16_t port = 0;
    int fd;
    CHECK(pw);
    CHECK(oc_emsmdb_imap_watch_params(&host, &port, &user, &password) == MAPI_E_NOT_FOUND && !host && !password);
    fd = open(pw, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd != -1 && fchmod(fd, 0600) == 0 && write(fd, "s3cret\nignored\n", 15) == 15 && close(fd) == 0);
    CHECK(lpcfg_set_cmdline(oc_lp_ctx, "mapistore:imap_host", "127.0.0.1"));
    CHECK(lpcfg_set_cmdline(oc_lp_ctx, "mapistore:imap_port", "143"));
    CHECK(lpcfg_set_cmdline(oc_lp_ctx, "mapistore:imap_master_password_file", pw));
    CHECK(oc_emsmdb_imap_watch_params(&host, &port, &user, &password) == MAPI_E_SUCCESS);
    CHECK(strcmp(host, "127.0.0.1") == 0 && port == 143 && strcmp(user, "openchange") == 0 && strcmp(password, "s3cret") == 0);
    oc_emsmdb_free(host); oc_emsmdb_free(user); oc_emsmdb_free(password);
    /* The master password only goes to a loopback Dovecot, as for the IMAP backend. */
    CHECK(lpcfg_set_cmdline(oc_lp_ctx, "mapistore:imap_host", "10.0.0.1"));
    host = password = NULL;
    CHECK(oc_emsmdb_imap_watch_params(&host, &port, &user, &password) == MAPI_E_NOT_FOUND && !host && !password);
    CHECK(lpcfg_set_cmdline(oc_lp_ctx, "mapistore:imap_host", "127.0.0.1"));
    CHECK(chmod(pw, 0644) == 0);
    CHECK(oc_emsmdb_imap_watch_params(&host, &port, &user, &password) == MAPI_E_NOT_FOUND && !host && !password);
    unlink(pw);
    return 0;
}

/* M5: a top-level IMAP mailbox created while Outlook is open has no folder yet; the change provisions it
   (as logon would) and Outlook's hierarchy table gets the row as added. */
static bool nova_created;
enum mapistore_error mapistore_backend_registered(const char *);  /* libmapistore, no public header */
static enum mapistore_error nova_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                          struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry;
    *list = NULL;
    if (!nova_created) return MAPISTORE_SUCCESS;
    entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "imap://alice%40example.invalid/Nova/");
    entry->name = talloc_strdup(entry, "Nova");
    entry->main_folder = false;
    entry->role = MAPISTORE_MAIL_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}

static int test_notify_new_top_level_mailbox(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct EcDoRpc_MAPI_REPL note;
    uint64_t fid = 0, ipm = 0;
    const struct FILETIME *rev;
    NTTIME added_rev;
    /* The fake needs the imap:// namespace to itself; an installed IMAP backend (a deployed lab) would
       open Nova instead. */
    if (mapistore_backend_registered("imap") == MAPISTORE_SUCCESS) {
        fprintf(stderr, "test_notify_new_top_level_mailbox skipped: an installed IMAP backend owns imap://\n");
        return 0;
    }
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "imapnova"; fake.backend.description = "test"; fake.backend.namespace = "imap://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = nova_contexts;
    fake.backend.create_context = fai_create_context; fake.context.get_root_folder = fai_root_folder;
    fake.properties.get_properties = unread_props;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications) != 0);
    CHECK(emsmdbp_notify_mailbox_changed(session->ctx, "Nova", '/', EMSMDBP_FOLDER_ADDED) == 0);
    nova_created = true;
    CHECK(emsmdbp_notify_mailbox_changed(session->ctx, "Nova", '/', EMSMDBP_FOLDER_ADDED) == 1);
    CHECK(openchangedb_get_fid(session->ctx->oc_ctx, session->ctx->username, "imap://alice%40example.invalid/Nova/", &fid) == MAPI_E_SUCCESS && fid);
    /* The row, then its parent's (the IPM subtree): a newer PidTagHierRev is what makes Outlook sync. */
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, session->ctx->username, EMSMDBP_TOP_INFORMATION_STORE, &ipm) == MAPI_E_SUCCESS);
    CHECK(execute_notifies(session, 4096, &note) == 2);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.TableEvent == TABLE_ROW_ADDED);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.HierarchyTableChangeUnion.HierarchyRowAddedNotification.FID == fid);
    CHECK((rev = emsmdbp_notify_hierrev(session->ctx, ipm)) != NULL);
    added_rev = ((NTTIME) rev->dwHighDateTime << 32) | rev->dwLowDateTime;
    CHECK(emsmdbp_notify_hierrev(session->ctx, fid) == NULL);
    /* Once provisioned it is a known folder: a change is a modified row. */
    CHECK(emsmdbp_notify_mailbox_changed(session->ctx, "Nova", '/', EMSMDBP_FOLDER_MODIFIED) == 1);
    CHECK(execute_notifies(session, 4096, &note) == 1);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.TableEvent == TABLE_ROW_MODIFIED);
    /* Deleted on the server: the row goes, and so does the folder (else Outlook's next sync brings it back). */
    nova_created = false;
    CHECK(emsmdbp_notify_mailbox_changed(session->ctx, "Nova", '/', EMSMDBP_FOLDER_DELETED) == 1);
    CHECK(execute_notifies(session, 4096, &note) == 2);
    CHECK(note.u.mapi_Notify.NotificationData.HierarchyTableChange.TableEvent == TABLE_ROW_DELETED);
    CHECK((rev = emsmdbp_notify_hierrev(session->ctx, ipm)) != NULL);
    CHECK((((NTTIME) rev->dwHighDateTime << 32) | rev->dwLowDateTime) > added_rev);
    CHECK(openchangedb_get_fid(session->ctx->oc_ctx, session->ctx->username, "imap://alice%40example.invalid/Nova/", &fid) != MAPI_E_SUCCESS);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* M6 FFI: a backend's poll names changed folders by URI; each becomes a row Outlook's deep table hears of. */
static const char *poll_contents_uri, *poll_parent_uri;
static enum mapistore_change_kind poll_parent_kind = MAPISTORE_CHANGE_FOLDER_ADDED;
static char poll_user[64];
static int poll_calls;
static enum mapistore_error fake_poll(struct mapistore_connection_info *ci, TALLOC_CTX *mem,
                                      struct mapistore_change **list, size_t *n)
{
    struct mapistore_change *c = talloc_zero_array(mem, struct mapistore_change, 3);
    poll_calls++;
    snprintf(poll_user, sizeof poll_user, "%s", ci && ci->username ? ci->username : "");
    *list = c;
    *n = 0;
    if (!poll_contents_uri) return MAPISTORE_SUCCESS;
    c[0].uri = talloc_strdup(c, poll_contents_uri);
    c[0].kind = MAPISTORE_CHANGE_CONTENTS;
    c[1].uri = talloc_strdup(c, poll_parent_uri);
    c[1].kind = poll_parent_kind;
    c[2].uri = talloc_strdup(c, "pollfake://nowhere/");
    c[2].kind = MAPISTORE_CHANGE_CONTENTS;
    *n = 3;
    return MAPISTORE_SUCCESS;
}

static int test_ffi_poll_changes(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    uint64_t quick = 0;
    uint32_t pending = 7;
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "pollfake"; fake.backend.description = "test"; fake.backend.namespace = "pollfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = no_contexts;
    fake.backend.poll_changes = fake_poll;
    fake.backend.create_context = fai_create_context; fake.context.get_root_folder = fai_root_folder;
    fake.properties.get_properties = unread_props;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(oc_emsmdb_poll_changes(NULL, &pending) == MAPI_E_INVALID_PARAMETER);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(oc_emsmdb_poll_changes(session, NULL) == MAPI_E_INVALID_PARAMETER);
    /* no deep hierarchy table: nobody to tell; yet the first poll takes the starting state, or a change made
       before Outlook registers its table would become the starting state and never be reported */
    poll_calls = 0;
    CHECK(oc_emsmdb_poll_changes(session, &pending) == MAPI_E_SUCCESS && pending == 0 && poll_calls == 1);
    CHECK(oc_emsmdb_poll_changes(session, &pending) == MAPI_E_SUCCESS && pending == 0 && poll_calls == 1);
    CHECK(open_hierarchy(session, TableFlags_Depth | TableFlags_SuppressNotifications) != 0);
    CHECK(oc_emsmdb_poll_changes(session, &pending) == MAPI_E_SUCCESS && pending == 0);
    CHECK(strcmp(poll_user, "alice@example.invalid") == 0);
    /* two folders of the IPM subtree, now the fake backend's */
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, session->ctx->username, first_fids[4], "Quick Step Settings", &quick)
          == MAPI_E_SUCCESS);
    CHECK(openchangedb_set_mapistoreURI(session->ctx->oc_ctx, session->ctx->username, sync_issues, "pollfake://contents/") == MAPI_E_SUCCESS);
    CHECK(openchangedb_set_mapistoreURI(session->ctx->oc_ctx, session->ctx->username, quick, "pollfake://parent/") == MAPI_E_SUCCESS);
    poll_contents_uri = "pollfake://contents/";
    poll_parent_uri = "pollfake://parent/";
    CHECK(oc_emsmdb_poll_changes(session, &pending) == MAPI_E_SUCCESS && pending == 1);
    /* the changed folder's row, and the parent's with a newer PidTagHierRev; the unknown URI is skipped */
    CHECK(execute_notifies(session, 4096, NULL) == 2);
    CHECK(emsmdbp_notify_hierrev(session->ctx, quick) != NULL && emsmdbp_notify_hierrev(session->ctx, sync_issues) == NULL);
    /* a subfolder renamed: the parent's PidTagHierRev moves on too, or cached Outlook keeps the old name */
    {
        const struct FILETIME *rev = emsmdbp_notify_hierrev(session->ctx, quick);
        NTTIME before = ((NTTIME) rev->dwHighDateTime << 32) | rev->dwLowDateTime;
        poll_parent_kind = MAPISTORE_CHANGE_FOLDER_RENAMED;
        CHECK(oc_emsmdb_poll_changes(session, &pending) == MAPI_E_SUCCESS && pending == 1);
        CHECK(execute_notifies(session, 4096, NULL) == 2);
        rev = emsmdbp_notify_hierrev(session->ctx, quick);
        CHECK(rev && (((NTTIME) rev->dwHighDateTime << 32) | rev->dwLowDateTime) > before);
        poll_parent_kind = MAPISTORE_CHANGE_FOLDER_ADDED;
    }
    poll_contents_uri = NULL;
    CHECK(oc_emsmdb_poll_changes(session, &pending) == MAPI_E_SUCCESS && pending == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* M6 FFI: free/busy needs no session; the first backend that implements it answers, with the given credentials. */
static char fb_seen[128];
static enum mapistore_error fake_freebusy(TALLOC_CTX *mem, const char *user, const char *password, const char *request,
                                          char **reply)
{
    snprintf(fb_seen, sizeof fb_seen, "%s:%s:%s", user, password, request);
    if (!strcmp(request, "fail")) return MAPISTORE_ERR_CONN_REFUSED;
    *reply = talloc_strdup(mem, "<schedule-response/>");
    return MAPISTORE_SUCCESS;
}

static int test_ffi_freebusy(void)
{
    static struct mapistore_backend fake;
    char *reply = (char *) "x";

    CHECK(oc_emsmdb_freebusy(NULL, "p", "r", &reply) == MAPI_E_INVALID_PARAMETER);
    CHECK(oc_emsmdb_freebusy("u", "p", "r", NULL) == MAPI_E_INVALID_PARAMETER);
    CHECK(oc_emsmdb_freebusy("u", "p", "r", &reply) == MAPI_E_NO_SUPPORT && reply == NULL);
    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "fbfake"; fake.backend.description = "test"; fake.backend.namespace = "fbfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = no_contexts;
    fake.backend.freebusy = fake_freebusy;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(oc_emsmdb_freebusy("alice@example.invalid", "pw", "BEGIN:VCALENDAR", &reply) == MAPI_E_SUCCESS);
    CHECK(reply && strcmp(reply, "<schedule-response/>") == 0);
    CHECK(strcmp(fb_seen, "alice@example.invalid:pw:BEGIN:VCALENDAR") == 0);
    oc_emsmdb_free(reply);
    CHECK(oc_emsmdb_freebusy("alice@example.invalid", "pw", "fail", &reply) == MAPI_E_CALL_FAILED && reply == NULL);
    return 0;
}

/* M6: a recurring appointment's exception is an embedded message in a hidden attachment (MS-OXOCAL 2.2.10.1);
   emsmdb's FastTransfer export writes it as NewAttach props StartEmbed props EndEmbed EndAttach. */
static int exc_marker, exc_inner;
static enum MAPITAGS exc_columns[32];
static uint16_t exc_ncolumns;
static enum mapistore_error exc_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                         struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *entry = talloc_zero(mem, struct mapistore_contexts_list);
    if (entry == NULL) return MAPISTORE_ERR_NO_MEMORY;
    entry->url = talloc_strdup(entry, "excfake://calendar/");
    entry->name = talloc_strdup(entry, "Calendar");
    entry->main_folder = true;
    entry->role = MAPISTORE_CALENDAR_ROLE;
    entry->prev = entry;  /* DLIST head: prev is the tail */
    *list = entry;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error exc_open_message(void *folder, TALLOC_CTX *mem, uint64_t mid, bool rw, void **msg)
{ *msg = &exc_marker; return MAPISTORE_SUCCESS; }
static enum mapistore_error exc_attachment_table(void *msg, TALLOC_CTX *mem, void **table, uint32_t *count)
{ *table = &exc_marker; *count = msg == &exc_inner ? 0 : 1; return MAPISTORE_SUCCESS; }
static enum mapistore_error exc_set_columns(void *table, uint16_t count, enum MAPITAGS *columns)
{
    if (count > 32) return MAPISTORE_ERR_INVALID_PARAMETER;
    memcpy(exc_columns, columns, count * sizeof *columns);
    exc_ncolumns = count;
    return MAPISTORE_SUCCESS;
}
static void *exc_value(TALLOC_CTX *mem, enum MAPITAGS tag)
{
    static const uint32_t method = afEmbeddedMessage, flags = 2 /* afException */;
    static const uint8_t hidden = 1;
    static struct FILETIME when = { 0x12345678, 0x01DB0000 };
    switch (tag) {
    case PidTagAttachMethod: return talloc_memdup(mem, &method, sizeof method);
    case PidTagAttachmentFlags: return talloc_memdup(mem, &flags, sizeof flags);
    case PidTagAttachmentHidden: return talloc_memdup(mem, &hidden, sizeof hidden);
    case PidTagExceptionStartTime: case PidTagExceptionEndTime: case PidTagExceptionReplaceTime:
        return talloc_memdup(mem, &when, sizeof when);
    case PidTagDisplayName: return talloc_strdup(mem, "Ocorrencia movida");
    default: return NULL;
    }
}
static enum mapistore_error exc_get_row(void *table, TALLOC_CTX *mem, enum mapistore_query_type type, uint32_t row,
                                        struct mapistore_property_data **data)
{
    uint16_t i;
    if (row != 0) return MAPISTORE_ERR_NOT_FOUND;
    *data = talloc_zero_array(mem, struct mapistore_property_data, exc_ncolumns + 1);
    if (*data == NULL) return MAPISTORE_ERR_NO_MEMORY;
    for (i = 0; i < exc_ncolumns; i++) {
        (*data)[i].data = exc_value(mem, exc_columns[i]);
        (*data)[i].error = (*data)[i].data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
    }
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error exc_open_attachment(void *msg, TALLOC_CTX *mem, uint32_t n, void **att)
{ *att = &exc_marker; return n == 0 ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND; }
static unsigned exc_embedded_opens;
static enum mapistore_error exc_open_embedded(void *att, TALLOC_CTX *mem, void **emb, uint64_t *mid,
                                              struct mapistore_message **msg)
{
    exc_embedded_opens++;
    static enum MAPITAGS rcols[] = { PidTagEmailAddress };
    static struct SPropTagArray columns = { 1, rcols };
    *emb = &exc_inner; *mid = (0x1234ULL << 16) | 1;  /* never listed in the sync's ID set (checked below) */
    *msg = talloc_zero(mem, struct mapistore_message);
    if (!*msg) return MAPISTORE_ERR_NO_MEMORY;
    /* a forwarded mail's own recipient */
    (*msg)->columns = &columns; (*msg)->recipients_count = 1;
    (*msg)->recipients = talloc_zero(*msg, struct mapistore_message_recipient);
    if (!(*msg)->recipients || !((*msg)->recipients->data = talloc_array(*msg, void *, 1))) return MAPISTORE_ERR_NO_MEMORY;
    (*msg)->recipients->type = MAPI_TO;
    (*msg)->recipients->data[0] = talloc_strdup(*msg, "y@example.invalid");
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error exc_props(void *obj, TALLOC_CTX *mem, uint16_t n, enum MAPITAGS *tags,
                                      struct mapistore_property_data *d)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        static const uint64_t cn = (0x99ULL << 16) | 1;
        d[i].data = tags[i] == PidTagMessageClass ? talloc_strdup(mem, "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}")
                    : tags[i] == PidTagSubject ? talloc_strdup(mem, "Excecao")
                    : tags[i] == PidTagChangeNumber || tags[i] == PidTagMid ? talloc_memdup(mem, &cn, sizeof cn) : NULL;
        d[i].error = d[i].data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
    }
    return MAPISTORE_SUCCESS;
}

/* offset of the 4-byte little-endian marker at or after from, or -1 */
static long marker_at(const DATA_BLOB *b, size_t from, uint32_t marker)
{
    size_t i;
    for (i = from; i + 4 <= b->length; i++) {
        if ((b->data[i] | b->data[i + 1] << 8 | b->data[i + 2] << 16 | (uint32_t) b->data[i + 3] << 24) == marker) return (long) i;
    }
    return -1;
}

static int test_fasttransfer_exception_attachment(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *cal = NULL, *msg = NULL;
    struct emsmdbp_object_synccontext *sc;
    struct oxcfxics_sync_data *sd;
    struct mapi_handles *fh;
    uint64_t ipm, fid;
    DATA_BLOB out;
    long attach, embed, subject, end_embed, end_attach;
    static const uint8_t excecao[] = { 'E', 0, 'x', 0, 'c', 0, 'e', 0, 'c', 0, 'a', 0, 'o', 0, 0, 0 };

    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "excfake"; fake.backend.description = "test"; fake.backend.namespace = "excfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = exc_contexts;
    fake.backend.create_context = fai_create_context; fake.context.get_root_folder = fai_root_folder;
    fake.folder.open_message = exc_open_message; fake.message.get_attachment_table = exc_attachment_table;
    fake.table.set_columns = exc_set_columns; fake.table.get_row = exc_get_row;
    fake.message.open_attachment = exc_open_attachment; fake.message.open_embedded_message = exc_open_embedded;
    fake.properties.get_properties = exc_props;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_SystemFolderID(session->ctx->oc_ctx, "alice@example.invalid", EMSMDBP_TOP_INFORMATION_STORE, &ipm) == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_fid_by_name(session->ctx->oc_ctx, "alice@example.invalid", ipm, "Calendar", &fid) == MAPI_E_SUCCESS);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapi_handles_add(session->ctx->handles_ctx, 0, &fh) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_open_folder(fh, session->ctx, mailbox, fid, &cal) == MAPISTORE_SUCCESS && emsmdbp_is_mapistore(cal));
    CHECK(emsmdbp_object_message_open(session, session->ctx, cal, fid, (0x5678ULL << 16) | 1, false, &msg, NULL) == MAPISTORE_SUCCESS);

    /* the embedded message's properties: those the sync asks of every message */
    sc = talloc_zero(session, struct emsmdbp_object_synccontext);
    sd = talloc_zero(session, struct oxcfxics_sync_data);
    CHECK(sc && sd && (sc->properties.aulPropTag = talloc_zero(sc, enum MAPITAGS)));
    /* RopSyncConfigure puts the messageChangeHeader props first; they must not reach the embedded message */
    SPropTagArray_add(sc, &sc->properties, PidTagMid);
    SPropTagArray_add(sc, &sc->properties, PidTagAssociated);
    SPropTagArray_add(sc, &sc->properties, PidTagMessageSize);
    SPropTagArray_add(sc, &sc->properties, PidTagChangeNumber);
    SPropTagArray_add(sc, &sc->properties, PidTagChangeKey);
    SPropTagArray_add(sc, &sc->properties, PidTagPredecessorChangeList);
    SPropTagArray_add(sc, &sc->properties, PidTagLastModificationTime);
    SPropTagArray_add(sc, &sc->properties, PidTagMessageClass);
    SPropTagArray_add(sc, &sc->properties, PidTagSubject);
    sd->ndr = ndr_push_init_ctx(sd);
    sd->cutmarks_ndr = ndr_push_init_ctx(sd);
    sd->eid_set = RAWIDSET_make(sd, false, true);
    CHECK(sd->ndr && sd->cutmarks_ndr && sd->eid_set);
    ndr_set_flags(&sd->ndr->flags, LIBNDR_FLAG_NOALIGN);
    ndr_set_flags(&sd->cutmarks_ndr->flags, LIBNDR_FLAG_NOALIGN);
    oxcfxics_push_messageChange_attachments(session->ctx, sc, sd, msg);
    out = ndr_push_blob(sd->ndr);
    CHECK(exc_embedded_opens == 1);
    attach = marker_at(&out, 0, NewAttach);
    embed = attach < 0 ? -1 : marker_at(&out, attach, StartEmbed);
    end_embed = embed < 0 ? -1 : marker_at(&out, embed, EndEmbed);
    end_attach = end_embed < 0 ? -1 : marker_at(&out, end_embed, EndAttach);
    CHECK(attach >= 0 && embed > attach && end_embed > embed && end_attach > end_embed);
    /* the attachment's own properties before the embedded message, the exception's subject inside it */
    CHECK(marker_at(&out, attach, PidTagAttachmentFlags) > attach && marker_at(&out, attach, PidTagAttachmentFlags) < embed);
    CHECK(marker_at(&out, attach, PidTagExceptionReplaceTime) > attach && marker_at(&out, attach, PidTagExceptionReplaceTime) < embed);
    subject = marker_at(&out, embed, PidTagSubject);
    CHECK(subject > embed && subject < end_embed && memcmp(out.data + subject + 8, excecao, sizeof excecao) == 0); /* tag, byte count, UTF-16 */
    /* its own recipients go along (a forwarded mail's To/Cc were dropped in cached mode, ultrareview) */
    CHECK(marker_at(&out, embed, StartRecip) > subject && marker_at(&out, embed, StartRecip) < end_embed);
    /* Outlook drops the whole series when the embedded message carries ICS header props (lab 2026-11-24) */
    CHECK(marker_at(&out, embed, PidTagChangeNumber) < 0 || marker_at(&out, embed, PidTagChangeNumber) > end_embed);
    /* ...but its own PidTagMid, zero, opens it, as gromox sends it: without it Outlook failed every series with
       exceptions (MAPI_E_BAD_VALUE, lab 2026-11-30) */
    CHECK(marker_at(&out, embed, PidTagMid) == embed + 4);
    CHECK(out.data[embed + 8] == 0 && memcmp(out.data + embed + 8, "\0\0\0\0\0\0\0\0", 8) == 0);
    /* an embedded message is no folder item: Outlook failed the folder ("no current item", 0x80040807) when the
       sync's IdsetGiven listed it (lab 2026-11-30) */
    CHECK(sd->eid_set->count == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

/* Online, Outlook moves a declined meeting from the calendar (DAV) to Deleted Items (IMAP) with
   RopMoveCopyMessages; the target store refuses another store's message, so emsmdb copies it there and takes
   it out of its own store only once the copy is saved. */
#define XS_MID ((0x4242ULL << 16) | 1)
struct xs_obj { int folder; char subject[32]; };
static struct xs_obj xs_src = { 1, "" }, xs_dst = { 2, "" };
static char xs_saved[32];
static bool xs_fail_save;
static uint64_t xs_deleted;
static bool xs_deleted_after_save;
static enum mapistore_error xs_contexts(const char *user, struct indexing_context *ictx, TALLOC_CTX *mem,
                                        struct mapistore_contexts_list **list)
{
    struct mapistore_contexts_list *a = talloc_zero(mem, struct mapistore_contexts_list);
    struct mapistore_contexts_list *b = a ? talloc_zero(a, struct mapistore_contexts_list) : NULL;
    if (b == NULL) return MAPISTORE_ERR_NO_MEMORY;
    a->url = talloc_strdup(a, "xsfake://src/"); a->name = talloc_strdup(a, "XsSrc"); a->role = MAPISTORE_MAIL_ROLE;
    b->url = talloc_strdup(b, "xsfake://dst/"); b->name = talloc_strdup(b, "XsDst"); b->role = MAPISTORE_MAIL_ROLE;
    a->next = b; b->prev = a; a->prev = b;  /* DLIST head: prev is the tail */
    *list = a;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error xs_create_context(TALLOC_CTX *mem, struct mapistore_connection_info *ci,
                                              struct indexing_context *ictx, const char *uri, void **ctx)
{ *ctx = strstr(uri, "src") ? &xs_src : &xs_dst; return MAPISTORE_SUCCESS; }
static enum mapistore_error xs_root_folder(void *ctx, TALLOC_CTX *mem, uint64_t fid, void **folder)
{ *folder = ctx; return MAPISTORE_SUCCESS; }
static enum mapistore_error xs_move_copy(void *t, void *s, TALLOC_CTX *mem, uint32_t n, uint64_t *mids, uint64_t *tmids,
                                         struct Binary_r **ck, struct Binary_r **pcl, uint8_t copy)
{ return MAPISTORE_ERR_DENIED; }
static enum mapistore_error xs_open_message(void *folder, TALLOC_CTX *mem, uint64_t mid, bool rw, void **msg)
{
    struct xs_obj *m;
    if (folder != &xs_src || mid != XS_MID) return MAPISTORE_ERR_NOT_FOUND;
    if ((m = talloc_zero(mem, struct xs_obj)) == NULL) return MAPISTORE_ERR_NO_MEMORY;
    strcpy(m->subject, "Recusada");
    *msg = m;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error xs_create_message(void *folder, TALLOC_CTX *mem, uint64_t mid, uint8_t fai, void **msg)
{
    if (folder != &xs_dst) return MAPISTORE_ERR_DENIED;
    *msg = talloc_zero(mem, struct xs_obj);
    return *msg ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}
static enum mapistore_error xs_available(void *obj, TALLOC_CTX *mem, struct SPropTagArray **props)
{
    *props = set_SPropTagArray(mem, 1, PR_SUBJECT_UNICODE);
    return *props ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}
static enum mapistore_error xs_props(void *obj, TALLOC_CTX *mem, uint16_t n, enum MAPITAGS *tags,
                                     struct mapistore_property_data *d)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        d[i].data = tags[i] == PR_SUBJECT_UNICODE && ((struct xs_obj *) obj)->subject[0]
                    ? talloc_strdup(mem, ((struct xs_obj *) obj)->subject) : NULL;
        d[i].error = d[i].data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
    }
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error xs_set_props(void *obj, struct SRow *row)
{
    uint32_t i;
    for (i = 0; i < row->cValues; i++) {
        if (row->lpProps[i].ulPropTag == PR_SUBJECT_UNICODE) {
            snprintf(((struct xs_obj *) obj)->subject, sizeof xs_saved, "%s", row->lpProps[i].value.lpszW);
        }
    }
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error xs_message_data(void *msg, TALLOC_CTX *mem, struct mapistore_message **data)
{ *data = talloc_zero(mem, struct mapistore_message); return *data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY; }
static enum mapistore_error xs_attachments(void *msg, TALLOC_CTX *mem, void **table, uint32_t *count)
{ *table = &xs_src; *count = 0; return MAPISTORE_SUCCESS; }
static enum mapistore_error xs_save(void *msg, TALLOC_CTX *mem)
{
    if (xs_fail_save) return MAPISTORE_ERR_CONN_REFUSED;
    strcpy(xs_saved, ((struct xs_obj *) msg)->subject);
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error xs_delete(void *folder, uint64_t mid, uint8_t flags)
{
    if (folder != &xs_src) return MAPISTORE_ERR_NOT_FOUND;
    xs_deleted = mid; xs_deleted_after_save = xs_saved[0] != 0;
    return MAPISTORE_SUCCESS;
}

static uint32_t xs_move(oc_emsmdb_session *session, struct mapi_handles *src, struct mapi_handles *dst, uint8_t copy)
{
    uint64_t mid = XS_MID;
    struct EcDoRpc_MAPI_REQ req = { .opnum = op_MAPI_MoveCopyMessages, .handle_idx = 0 };
    struct EcDoRpc_MAPI_REPL repl = {0};
    uint32_t handles[2] = { src->handle, dst->handle };
    uint16_t size = 0;
    req.u.mapi_MoveCopyMessages.handle_idx = 1;
    req.u.mapi_MoveCopyMessages.count = 1; req.u.mapi_MoveCopyMessages.message_id = &mid;
    req.u.mapi_MoveCopyMessages.WantCopy = copy;
    xs_saved[0] = 0; xs_deleted = 0; xs_deleted_after_save = false;
    if (EcDoRpc_RopMoveCopyMessages(session, session->ctx, &req, &repl, handles, &size) != MAPI_E_SUCCESS) return 0xFFFFFFFF;
    return repl.error_code;
}

static int test_move_across_stores_copies_then_deletes(void)
{
    struct mapistore_backend fake;
    oc_emsmdb_session *session;
    const char *name, *prefix;
    struct emsmdbp_object *mailbox, *src = NULL, *dst = NULL;
    struct mapi_handles *sh, *dh;
    uint64_t sfid = 0, dfid = 0;

    memset(&fake, 0, sizeof fake);
    CHECK(mapistore_backend_init_defaults(&fake) == MAPISTORE_SUCCESS);
    fake.backend.name = "xsfake"; fake.backend.description = "test"; fake.backend.namespace = "xsfake://";
    fake.backend.init = fake_backend_init; fake.backend.list_contexts = xs_contexts;
    fake.backend.create_context = xs_create_context; fake.context.get_root_folder = xs_root_folder;
    fake.folder.move_copy_messages = xs_move_copy; fake.folder.open_message = xs_open_message;
    fake.folder.create_message = xs_create_message; fake.folder.delete_message = xs_delete;
    fake.properties.get_available_properties = xs_available; fake.properties.get_properties = xs_props;
    fake.properties.set_properties = xs_set_props; fake.message.get_message_data = xs_message_data;
    fake.message.get_attachment_table = xs_attachments; fake.message.save = xs_save;
    CHECK(mapistore_backend_register(&fake) == MAPISTORE_SUCCESS);
    CHECK(connect_as("alice@example.invalid", ORG_OU "alice-0001", &session, &name, &prefix) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_mailbox_provision(session->ctx, "alice@example.invalid") == MAPI_E_SUCCESS);
    CHECK(openchangedb_get_fid(session->ctx->oc_ctx, session->ctx->username, "xsfake://src/", &sfid) == MAPI_E_SUCCESS && sfid);
    CHECK(openchangedb_get_fid(session->ctx->oc_ctx, session->ctx->username, "xsfake://dst/", &dfid) == MAPI_E_SUCCESS && dfid);
    mailbox = emsmdbp_object_mailbox_init(session, session->ctx, ORG_OU "alice-0001", true);
    CHECK(mailbox && mapi_handles_add(session->ctx->handles_ctx, 0, &sh) == MAPI_E_SUCCESS);
    CHECK(mapi_handles_add(session->ctx->handles_ctx, 0, &dh) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_object_open_folder(sh, session->ctx, mailbox, sfid, &src) == MAPISTORE_SUCCESS);
    CHECK(emsmdbp_object_open_folder(dh, session->ctx, mailbox, dfid, &dst) == MAPISTORE_SUCCESS);
    CHECK(mapi_handles_set_private_data(sh, src) == MAPI_E_SUCCESS && mapi_handles_set_private_data(dh, dst) == MAPI_E_SUCCESS);
    CHECK(emsmdbp_get_contextID(src) != emsmdbp_get_contextID(dst));

    /* the copy not saved: the meeting stays in the calendar and Outlook hears the move failed */
    xs_fail_save = true;
    CHECK(xs_move(session, sh, dh, 0) != MAPI_E_SUCCESS && xs_deleted == 0);
    xs_fail_save = false;
    /* a copy keeps the original */
    CHECK(xs_move(session, sh, dh, 1) == MAPI_E_SUCCESS && strcmp(xs_saved, "Recusada") == 0 && xs_deleted == 0);
    /* a move: copied with its properties, then deleted from its own store */
    CHECK(xs_move(session, sh, dh, 0) == MAPI_E_SUCCESS && strcmp(xs_saved, "Recusada") == 0);
    CHECK(xs_deleted == XS_MID && xs_deleted_after_save);
    /* a move into its own folder (Outlook drops an item back on its folder) is done, nothing to change */
    CHECK(xs_move(session, sh, sh, 0) == MAPI_E_SUCCESS && xs_deleted == 0 && xs_saved[0] == 0);
    oc_emsmdb_disconnect(session);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s smb.conf\n", argv[0]); return 2; }
    talloc_enable_null_tracking();
    if (test_openchangedb_url_not_logged() || test_disconnect_null() || test_execute_null_session() || test_connect_without_samdb(argv[1]) ||
        test_directory_ldb_opens(argv[1]) ||
        test_connect_success() || test_connect_dn_case_insensitive() || test_connect_other_users_dn() ||
        test_connect_inactive() || test_connect_unknown_user() || test_connect_filter_metacharacters() ||
        test_provision_native_mailbox() || test_provision_idempotent() || test_create_native_subfolder() || test_create_search_folder_at_root() || test_table_cursor_end_and_backward() || test_table_instance_props() || test_delete_attach_without_message() || test_open_embedded_reply_size() || test_import_hierarchy_change_without_class() ||
        test_notify_row_modified() || test_notify_contents_changed() || test_notify_contents_reloads_backend_table() || test_modify_permissions_openchangedb_folder() || test_notify_without_table() || test_notify_after_table_release() || test_notify_overflow_kept() ||
        test_address_types_locale_fallback() ||
        test_get_message_status_reply_ropid() ||
        test_logon_private_mailbox() || test_logon_other_users_dn() ||
        test_provision_backend_takes_over_inbox() || test_provision_fallback_after_native() || test_provision_store_down_keeps_folders() ||
        test_provision_backend_takes_over_drafts() || test_outbox_taken_over() ||
        test_fai_in_backend_root_kept_in_openchangedb() || test_unread_count_from_backend() || test_native_message_without_freebusy_subject_opens() || test_view_clsid_kept() || test_links_to_gone_folder_deleted() || test_source_key_guid_with_zero_byte() ||
        test_connect_fails_closed() || test_connect_passes_credentials() || test_execute() || test_fid_for_mailbox_utf7() || test_ffi_folder_changed() || test_ffi_poll_changes() || test_ffi_freebusy() || test_notify_new_top_level_mailbox() ||
        test_fasttransfer_exception_attachment() || test_move_across_stores_copies_then_deletes() ||
        test_ffi_watch_params(argv[1])) return 1;  /* last: it leaves mapistore:imap_* options set */
    talloc_free(oc_root);
    printf("oc_emsmdb null handles, directory connect checks and bounded execute: OK\n");
    return 0;
}
