import unittest
from pathlib import Path


MAIN = Path(__file__).parents[1] / "firmware" / "tiny_touch_unified" / "main"


class ProtocolSixFirmwareTests(unittest.TestCase):
    def source(self, name: str) -> str:
        return (MAIN / name).read_text()

    def test_no_firmware_software_restart_path(self) -> None:
        source = "\n".join(path.read_text() for path in MAIN.glob("*.c"))
        self.assertNotIn("esp_restart", source)
        self.assertNotIn("RTC_CNTL_FORCE_DOWNLOAD_BOOT", source)

    def test_piv_certificates_separate_login_and_keychain_usage(self) -> None:
        piv = self.source("piv.c")
        self.assertIn("#define PIV_IDENTITY_SCHEMA 3", piv)
        self.assertIn("MBEDTLS_X509_KU_KEY_ENCIPHERMENT", piv)
        self.assertIn("MBEDTLS_X509_KU_DIGITAL_SIGNATURE", piv)
        self.assertIn("if (result == 0 && !key_management)", piv)
        self.assertNotIn(
            "MBEDTLS_X509_KU_DIGITAL_SIGNATURE | "
            "MBEDTLS_X509_KU_KEY_ENCIPHERMENT",
            piv,
        )

    def test_fingerprint_auth_requires_presence(self) -> None:
        source = self.source("touch_pin_hid.c")
        self.assertIn("if (!present || !runtime.presence_armed)", source)
        auth_pause = source.index("if (fingerprint_prompted_authorization_active())")
        auth_resume = source.index("TickType_t now", auth_pause)
        paused_source = source[auth_pause:auth_resume]
        self.assertIn("runtime.presence_armed = false", paused_source)
        self.assertIn("auth_wait_for_lift", paused_source)
        self.assertIn("if (!fingerprint_is_ready())", source)
        self.assertIn("wait_hid_ready()", source)
        self.assertNotIn("fingerprint_service_health", source)
        self.assertNotIn("usb_runtime", source)

    def test_development_auth_bypass_is_explicitly_opt_in(self) -> None:
        project = (MAIN.parent / "CMakeLists.txt").read_text()
        component = self.source("CMakeLists.txt")
        console = self.source("config_console.c")
        self.assertIn("option(TINYTOUCH_DEVELOPMENT_SKIP_FINGERPRINT_AUTH", project)
        self.assertIn("OFF)", project)
        self.assertIn("if(TINYTOUCH_DEVELOPMENT_SKIP_FINGERPRINT_AUTH)", component)
        self.assertIn("#ifdef TINYTOUCH_DEVELOPMENT_SKIP_FINGERPRINT_AUTH", console)


if __name__ == "__main__":
    unittest.main()
