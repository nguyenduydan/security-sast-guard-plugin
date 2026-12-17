"""Unit tests for ASP.NET WebForms, IIS, Auth/OTP, and DB security SAST rules."""

# pylint: disable=redefined-outer-name

from pathlib import Path

import pytest

from src.domain.cwe_owasp_mapper import CWEOWASPMapper
from src.domain.rule_integrity import RuleIntegrityValidator
from src.domain.sast_scanner import SASTScanner


@pytest.fixture
def scanner() -> SASTScanner:
    """Fixture returning initialized SASTScanner instance."""
    return SASTScanner()


def test_aspnet_webmethod_and_admin_dashboard_exposure(
    scanner: SASTScanner, tmp_path: Path
) -> None:
    """Verify detection of WebMethod/asmx endpoints and Hangfire/Swagger."""
    cs_file = tmp_path / "ReportService.asmx.cs"
    cs_file.write_text(
        '[WebService(Namespace = "http://tempuri.org/")]\n'
        "public class ReportService : System.Web.Services.WebService {\n"
        "    [WebMethod(EnableSession = true)]\n"
        '    public static string ExportData() { return "ok"; }\n'
        "}\n"
        "public void Configure(IAppBuilder app) {\n"
        '    app.UseHangfireDashboard("/hangfire");\n'
        "    app.UseSwaggerUI();\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan(str(cs_file))
    rule_ids = {f.get("rule_id") for f in findings}
    assert "ASP_NET_WEBMETHOD_EXPOSURE" in rule_ids
    assert "ASPNET_ADMIN_DASHBOARD_EXPOSURE" in rule_ids

    # Safe Hangfire with Authorization filter should NOT trigger dashboard exposure
    safe_startup = tmp_path / "SafeStartup.cs"
    safe_startup.write_text(
        'app.UseHangfireDashboard("/hangfire", new DashboardOptions '
        "{ Authorization = new[] { new AdminOnlyFilter() } });\n",
        encoding="utf-8",
    )
    safe_findings = scanner.scan(str(safe_startup))
    assert all(
        f.get("rule_id") != "ASPNET_ADMIN_DASHBOARD_EXPOSURE" for f in safe_findings
    )


def test_upload_direct_access_and_pdf_embedded_script(
    scanner: SASTScanner, tmp_path: Path
) -> None:
    """Verify detection of /Uploads/ exposure, FileName SaveAs, and PDF XSS."""
    handler_file = tmp_path / "UploadHandler.cs"
    handler_file.write_text(
        'var savePath = Server.MapPath("~/Uploads/" + fileUpload.FileName);\n'
        "fileUpload.SaveAs(Path.Combine(dir, fileUpload.FileName));\n"
        'Response.AddHeader("Content-Disposition", "inline; filename=doc.pdf");\n',
        encoding="utf-8",
    )

    findings = scanner.scan(str(handler_file))
    rule_ids = {f.get("rule_id") for f in findings}
    assert "ASPNET_UPLOAD_DIRECT_ACCESS" in rule_ids
    assert "PDF_EMBEDDED_SCRIPT_RISK" in rule_ids

    aspx_file = tmp_path / "Viewer.aspx"
    aspx_file.write_text(
        '<iframe src="/Uploads/report.pdf"></iframe>\n',
        encoding="utf-8",
    )
    aspx_findings = scanner.scan(str(aspx_file))
    aspx_rule_ids = {f.get("rule_id") for f in aspx_findings}
    assert "ASPNET_UPLOAD_DIRECT_ACCESS" in aspx_rule_ids
    assert "PDF_EMBEDDED_SCRIPT_RISK" in aspx_rule_ids

    # Safe download handler using Guid, attachment, nosniff, and CSP sandbox
    safe_ashx = tmp_path / "Download.ashx.cs"
    safe_ashx.write_text(
        'var safeName = Guid.NewGuid().ToString("N") + ".pdf";\n'
        'Response.AddHeader("Content-Disposition", "attachment; filename=" + safe);\n'
        'Response.AddHeader("X-Content-Type-Options", "nosniff");\n'
        'Response.AddHeader("Content-Security-Policy", "default-src \'none\';");\n',
        encoding="utf-8",
    )
    safe_findings = scanner.scan(str(safe_ashx))
    safe_ids = {f.get("rule_id") for f in safe_findings}
    assert "ASPNET_UPLOAD_DIRECT_ACCESS" not in safe_ids
    assert "PDF_EMBEDDED_SCRIPT_RISK" not in safe_ids
    assert "SECURITY_HEADER_MISCONFIGURATION" not in safe_ids


def test_auth_enumeration_and_otp_reauth(scanner: SASTScanner, tmp_path: Path) -> None:
    """Verify user enumeration, client-only OTP timers, and missing re-auth."""
    auth_cs = tmp_path / "AuthController.cs"
    auth_cs.write_text(
        "public void ForgotPassword(string email) {\n"
        '    if (user == null) { lblError.Text = "Email does not exist"; return; }\n'
        "}\n"
        "public void UpdateEmail(int userId, string newEmail) {\n"
        "    repo.SaveEmail(userId, newEmail);\n"
        "}\n",
        encoding="utf-8",
    )
    cs_findings = scanner.scan(str(auth_cs))
    cs_ids = {f.get("rule_id") for f in cs_findings}
    assert "AUTH_USER_ENUMERATION" in cs_ids
    assert "OTP_RATE_LIMIT_AND_REAUTH_MISSING" in cs_ids

    otp_js = tmp_path / "otp_timer.js"
    otp_js.write_text(
        "setInterval(function() { otpCooldown--; }, 1000);\n",
        encoding="utf-8",
    )
    js_findings = scanner.scan(str(otp_js))
    assert any(
        f.get("rule_id") == "OTP_RATE_LIMIT_AND_REAUTH_MISSING" for f in js_findings
    )

    # Safe neutral response & UpdateEmail requiring currentPassword
    safe_auth = tmp_path / "SafeAuth.cs"
    safe_auth.write_text(
        'lblMessage.Text = "If the email exists, instructions have been sent.";\n'
        "public void UpdateEmail(int id, string email, string currentPassword) {}\n",
        encoding="utf-8",
    )
    safe_findings = scanner.scan(str(safe_auth))
    safe_ids = {f.get("rule_id") for f in safe_findings}
    assert "AUTH_USER_ENUMERATION" not in safe_ids
    assert "OTP_RATE_LIMIT_AND_REAUTH_MISSING" not in safe_ids


def test_cookies_headers_and_frontend_assets(
    scanner: SASTScanner, tmp_path: Path
) -> None:
    """Verify insecure cookies, duplicate headers, and old/uncached JS assets."""
    web_config = tmp_path / "Web.config"
    web_config.write_text(
        "<configuration>\n"
        "  <system.web>\n"
        '    <httpCookies httpOnlyCookies="true" />\n'
        '    <httpRuntime enableVersionHeader="true" />\n'
        '    <trace enabled="true" />\n'
        "  </system.web>\n"
        "</configuration>\n",
        encoding="utf-8",
    )
    cfg_findings = scanner.scan(str(web_config))
    cfg_ids = {f.get("rule_id") for f in cfg_findings}
    assert "INSECURE_COOKIE_FLAGS" in cfg_ids
    assert "SECURITY_HEADER_MISCONFIGURATION" in cfg_ids
    assert "ASPNET_ADMIN_DASHBOARD_EXPOSURE" in cfg_ids

    cookie_cs = tmp_path / "SessionModule.cs"
    cookie_cs.write_text(
        'Response.Cookies.Set(Request.Cookies["ASP.NET_SessionId"]);\n'
        'Response.Headers.Add("X-Frame-Options", "SAMEORIGIN");\n',
        encoding="utf-8",
    )
    cs_findings = scanner.scan(str(cookie_cs))
    cs_ids = {f.get("rule_id") for f in cs_findings}
    assert "INSECURE_COOKIE_FLAGS" in cs_ids
    assert "SECURITY_HEADER_MISCONFIGURATION" in cs_ids

    old_jq = "".join(["jquery-1.", "10.2.min.js"])
    master_aspx = tmp_path / "Site.Master"
    master_aspx.write_text(
        f'<script src="/Scripts/{old_jq}"></script>\n'
        '<script src="/Scripts/moment.min.js?v=1"></script>\n'
        '<link rel="stylesheet" href="/Content/site.css" />\n',
        encoding="utf-8",
    )
    master_findings = scanner.scan(str(master_aspx))
    assert (
        sum(
            1
            for f in master_findings
            if f.get("rule_id") == "OUTDATED_FRONTEND_LIBRARY_OR_UNCACHED_ASSET"
        )
        == 3
    )

    # Safe Web.config <httpCookies> & versioned modern script
    safe_jq = "".join(["jquery-3.", "7.1.min.js"])
    safe_config = tmp_path / "SafeWeb.config"
    safe_config.write_text(
        '<httpCookies httpOnlyCookies="true" requireSSL="true" sameSite="Lax" />\n'
        f'<script src="/Scripts/{safe_jq}?v=20261217"></script>\n',
        encoding="utf-8",
    )
    safe_findings = scanner.scan(str(safe_config))
    safe_ids = {f.get("rule_id") for f in safe_findings}
    assert "INSECURE_COOKIE_FLAGS" not in safe_ids
    assert "OUTDATED_FRONTEND_LIBRARY_OR_UNCACHED_ASSET" not in safe_ids


def test_hardcoded_aspnet_keys_and_db_privileges(
    scanner: SASTScanner, tmp_path: Path
) -> None:
    """Verify hardcoded machineKey, fallback secrets, db_owner, and TDE off."""
    val_key = "A1B2C3D4" * 4
    dec_key = "01234567" * 4
    config_file = tmp_path / "Web.config"
    config_file.write_text(
        f'<machineKey validationKey="{val_key}" decryptionKey="{dec_key}" />\n'
        '<add name="Db" connectionString='
        '"Server=srv;User Id=sa;Password=ProdSecret99;Encrypt=False" />\n',
        encoding="utf-8",
    )
    cfg_findings = scanner.scan(str(config_file))
    cfg_ids = {f.get("rule_id") for f in cfg_findings}
    assert "HARDCODED_ASPNET_CRYPTO_OR_CONNSTRING" in cfg_ids
    assert "DB_EXCESSIVE_PRIVILEGE_OR_NO_TDE" in cfg_ids

    cs_file = tmp_path / "CryptoHelper.cs"
    cs_file.write_text(
        'var k = ConfigurationManager.AppSettings["TripleDesKey"] '
        '?? "FallbackSecret99";\n',
        encoding="utf-8",
    )
    cs_findings = scanner.scan(str(cs_file))
    assert any(
        f.get("rule_id") == "HARDCODED_ASPNET_CRYPTO_OR_CONNSTRING" for f in cs_findings
    )

    sql_file = tmp_path / "grant_roles.sql"
    sql_file.write_text(
        "EXEC sp_addrolemember 'db_owner', 'app_user';\n"
        "ALTER DATABASE AppDb SET ENCRYPTION OFF;\n",
        encoding="utf-8",
    )
    sql_findings = scanner.scan(str(sql_file))
    assert (
        sum(
            1
            for f in sql_findings
            if f.get("rule_id") == "DB_EXCESSIVE_PRIVILEGE_OR_NO_TDE"
        )
        == 2
    )

    # Safe AutoGenerate machineKey & Environment variable without fallback
    safe_file = tmp_path / "SafeCrypto.cs"
    safe_file.write_text(
        'var k = Environment.GetEnvironmentVariable("TRIPLEDES_KEY");\n'
        '<machineKey validationKey="AutoGenerate,IsolateApps" '
        'decryptionKey="AutoGenerate,IsolateApps" />\n',
        encoding="utf-8",
    )
    safe_findings = scanner.scan(str(safe_file))
    assert all(
        f.get("rule_id") != "HARDCODED_ASPNET_CRYPTO_OR_CONNSTRING"
        for f in safe_findings
    )


def test_cwe_owasp_mappings_and_redos_integrity(scanner: SASTScanner) -> None:
    """Verify new ASP.NET rule IDs have CWE/OWASP mappings and pass ReDoS checks."""
    new_rule_ids = [
        "ASP_NET_WEBMETHOD_EXPOSURE",
        "ASPNET_ADMIN_DASHBOARD_EXPOSURE",
        "ASPNET_UPLOAD_DIRECT_ACCESS",
        "PDF_EMBEDDED_SCRIPT_RISK",
        "AUTH_USER_ENUMERATION",
        "OTP_RATE_LIMIT_AND_REAUTH_MISSING",
        "INSECURE_COOKIE_FLAGS",
        "SECURITY_HEADER_MISCONFIGURATION",
        "OUTDATED_FRONTEND_LIBRARY_OR_UNCACHED_ASSET",
        "HARDCODED_ASPNET_CRYPTO_OR_CONNSTRING",
        "DB_EXCESSIVE_PRIVILEGE_OR_NO_TDE",
    ]
    mapper = CWEOWASPMapper()
    for rule_id in new_rule_ids:
        mapping = mapper.get_mapping(rule_id)
        assert mapping.cwe_id != "CWE-699", f"Missing CWE mapping for {rule_id}"

    validator = RuleIntegrityValidator()
    rules = scanner.get_rules()
    for rule in rules:
        if rule.get("id") in new_rule_ids:
            for pattern in rule.get("patterns", []):
                assert validator.validate_no_redos(pattern), (
                    f"Pattern failed ReDoS check in {rule.get('id')}: {pattern}"
                )
