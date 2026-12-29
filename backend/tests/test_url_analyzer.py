import asyncio
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import analyze_url_endpoint  # noqa: E402
from app.schemas import URLAnalysisRequest, URLAnalysisResponse  # noqa: E402
from app.services.url_analyzer import analyze_url  # noqa: E402


class URLAnalyzerTests(unittest.TestCase):
    def test_sbi_hostname_is_parsed_without_false_positive_subdomain_flags(self):
        result = analyze_url("https://www.sbi.co.in/")

        self.assertEqual(result["classification"], "Likely Legitimate")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["hostname"], "www.sbi.co.in")
        self.assertEqual(result["subdomain"], "www")
        self.assertEqual(result["registered_domain"], "sbi.co.in")
        self.assertEqual(result["public_suffix"], "co.in")
        self.assertTrue(result["trusted_domain"])
        self.assertNotIn("excessive_subdomains", result["indicators"])
        self.assertNotIn("possible_brand_impersonation", result["indicators"])

    def test_sbi_registered_domain_without_www_is_likely_legitimate(self):
        result = analyze_url("https://sbi.co.in/")

        self.assertEqual(result["classification"], "Likely Legitimate")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["hostname"], "sbi.co.in")
        self.assertEqual(result["subdomain"], "")
        self.assertEqual(result["registered_domain"], "sbi.co.in")
        self.assertEqual(result["public_suffix"], "co.in")
        self.assertTrue(result["trusted_domain"])
        self.assertNotIn("possible_brand_impersonation", result["indicators"])

    def test_configured_trust_requires_an_exact_hostname(self):
        result = analyze_url("https://github.com.attacker.example/overview")

        self.assertFalse(result["trusted_domain"])
        self.assertIn("possible_brand_impersonation", result["indicators"])

    def test_trusted_brand_name_is_not_itself_a_phishing_keyword(self):
        result = analyze_url("https://paypal.com/")

        self.assertTrue(result["trusted_domain"])
        self.assertNotIn("phishing_keywords", result["indicators"])
        self.assertEqual(result["classification"], "Likely Legitimate")

    def test_brand_combo_and_phishing_path_are_flagged(self):
        result = analyze_url("http://sbi-kyc-update.example/verify")

        self.assertIn("lookalike_domain", result["indicators"])
        self.assertIn("suspicious_path", result["indicators"])
        self.assertIn("phishing_keywords", result["indicators"])
        self.assertGreaterEqual(result["risk_score"], 25)

    def test_brand_in_subdomain_is_compared_to_registered_domain(self):
        result = analyze_url("https://sbi.co.in.fake-site.com/")

        self.assertEqual(result["registered_domain"], "fake-site.com")
        self.assertEqual(result["subdomain"], "sbi.co.in")
        self.assertFalse(result["trusted_domain"])
        self.assertIn("possible_brand_impersonation", result["indicators"])
        self.assertEqual(result["classification"], "High Risk")
        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["risk_score"], 60)
        brand_warning = next(
            warning for warning in result["warning_indicators"]
            if warning["code"] == "possible_brand_impersonation"
        )
        self.assertEqual(brand_warning["severity"], "high")
        self.assertEqual(brand_warning["risk_points"], 75)
        self.assertIn("sbi", brand_warning["detail"])
        self.assertEqual(result["risk_score"], 90)

    def test_common_brands_in_subdomains_of_unrelated_domains_are_high_risk(self):
        brand_domains = {
            "sbi": "sbi.co.in",
            "paypal": "paypal.com",
            "google": "google.com",
            "hdfc": "hdfcbank.com",
            "icici": "icicibank.com",
            "amazon": "amazon.com",
        }

        for brand, deceptive_subdomain in brand_domains.items():
            with self.subTest(brand=brand):
                result = analyze_url(f"https://{deceptive_subdomain}.fake-site.com/")

                self.assertEqual(result["registered_domain"], "fake-site.com")
                self.assertIn("possible_brand_impersonation", result["indicators"])
                self.assertEqual(result["classification"], "High Risk")
                self.assertGreaterEqual(result["risk_score"], 75)
                warning = next(
                    item for item in result["warning_indicators"]
                    if item["code"] == "possible_brand_impersonation"
                )
                self.assertIn(brand, warning["detail"])
                self.assertEqual(warning["risk_points"], 75)

    def test_brand_substrings_in_ordinary_domains_are_not_impersonation(self):
        for url in (
            "https://googleanalytics.com/",
            "https://paypalish-app.example/",
            "https://amazonas-market.example/",
        ):
            with self.subTest(url=url):
                result = analyze_url(url)

                self.assertNotIn("possible_brand_impersonation", result["indicators"])
                self.assertNotIn("lookalike_domain", result["indicators"])
                self.assertLess(result["risk_score"], 25)

    def test_brand_names_in_paths_do_not_trigger_brand_impersonation(self):
        result = analyze_url("https://example.com/paypal/account")

        self.assertNotIn("possible_brand_impersonation", result["indicators"])
        self.assertEqual(result["registered_domain"], "example.com")

    def test_analysis_does_not_resolve_or_connect_to_the_submitted_host(self):
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError("DNS lookup attempted")),
            patch("socket.create_connection", side_effect=AssertionError("Network connection attempted")),
        ):
            result = analyze_url("https://sbi.co.in.fake-site.com/")

        self.assertEqual(result["registered_domain"], "fake-site.com")
        self.assertEqual(result["classification"], "High Risk")

    def test_comprehensive_url_analyzer_cases(self):
        cases = (
            ("https://www.sbi.co.in/", "sbi.co.in", "Likely Legitimate", 0, None, set()),
            (
                "https://sbi.co.in.fake-site.com/",
                "fake-site.com",
                "High Risk",
                90,
                "sbi",
                {"excessive_subdomains", "possible_brand_impersonation"},
            ),
            ("https://github.com/", "github.com", "Likely Legitimate", 0, None, set()),
            (
                "https://paypa1.com/login",
                "paypa1.com",
                "High Risk",
                62,
                "paypal",
                {"lookalike_domain", "suspicious_path", "phishing_keywords"},
            ),
            ("https://google.com/", "google.com", "Likely Legitimate", 0, None, set()),
            (
                "http://192.168.1.1/login",
                "",
                "High Risk",
                77,
                None,
                {"ip_address_host", "suspicious_path", "phishing_keywords"},
            ),
            (
                "https://bit.ly/free-prize-claim",
                "bit.ly",
                "Suspicious",
                57,
                None,
                {"url_shortener", "suspicious_path", "phishing_keywords"},
            ),
            ("https://www.amazon.in/", "amazon.in", "Likely Legitimate", 0, None, set()),
        )

        for url, registered_domain, classification, score, brand, suspicious_codes in cases:
            with self.subTest(url=url):
                result = URLAnalysisResponse(**analyze_url(url))

                self.assertEqual(result.registered_domain, registered_domain)
                self.assertEqual(result.classification, classification)
                self.assertEqual(result.risk_score, score)
                self.assertEqual(
                    result.indicators,
                    [warning.code for warning in result.warning_indicators],
                )
                self.assertEqual(
                    result.risk_score,
                    min(100, sum(warning.risk_points for warning in result.warning_indicators)),
                )
                actual_suspicious_codes = {
                    warning.code for warning in result.warning_indicators
                    if warning.severity in {"medium", "high"}
                }
                self.assertEqual(actual_suspicious_codes, suspicious_codes)

                if brand:
                    brand_warnings = [
                        warning for warning in result.warning_indicators
                        if warning.code in {"lookalike_domain", "possible_brand_impersonation"}
                    ]
                    self.assertTrue(brand_warnings)
                    self.assertTrue(
                        any(brand in warning.detail.lower() for warning in brand_warnings)
                    )

    def test_api_response_uses_the_same_score_and_indicator_points(self):
        async def analyze_through_route():
            with patch(
                "app.main.db_manager.save_scan",
                new_callable=AsyncMock,
                return_value=None,
            ):
                return await analyze_url_endpoint(
                    URLAnalysisRequest(url="https://sbi.co.in.fake-site.com/"),
                    user_id=None,
                )

        result = asyncio.run(analyze_through_route())
        self.assertIsInstance(result, URLAnalysisResponse)
        self.assertEqual(result.registered_domain, "fake-site.com")
        self.assertEqual(result.classification, "High Risk")
        self.assertEqual(result.risk_score, 90)
        self.assertEqual(
            result.risk_score,
            min(100, sum(warning.risk_points for warning in result.warning_indicators)),
        )

    def test_homoglyph_domain_is_flagged(self):
        result = analyze_url("http://paypa1.com/login-verify")

        self.assertIn("lookalike_domain", result["indicators"])
        self.assertIn("unencrypted_http", result["indicators"])
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_shortener_and_suspicious_path_are_flagged(self):
        result = analyze_url("https://bit.ly/free-prize-claim")

        self.assertIn("url_shortener", result["indicators"])
        self.assertIn("suspicious_path", result["indicators"])
        self.assertGreaterEqual(result["risk_score"], 25)

    def test_https_does_not_override_suspicious_path(self):
        result = analyze_url("https://example.com/verify-account")

        self.assertIn("https_scheme", result["indicators"])
        self.assertIn("suspicious_path", result["indicators"])
        self.assertEqual(result["classification"], "Suspicious")

    def test_http_alone_is_not_classified_as_a_scam(self):
        result = analyze_url("http://example.com/")

        self.assertIn("unencrypted_http", result["indicators"])
        self.assertEqual(result["classification"], "Likely Legitimate")

    def test_ip_hostname_is_flagged(self):
        result = analyze_url("https://192.0.2.1/login")

        self.assertIn("ip_address_host", result["indicators"])
        self.assertIn("suspicious_path", result["indicators"])

    def test_malformed_url_is_distinguished(self):
        result = analyze_url("https://bad host")

        self.assertEqual(result["classification"], "Invalid")
        self.assertEqual(result["risk_level"], "Unknown")
        self.assertEqual(result["indicators"], ["invalid_url"])

    def test_each_indicator_includes_severity_and_explanation(self):
        result = analyze_url("https://bit.ly/verify-account")

        self.assertTrue(result["warning_indicators"])
        self.assertEqual(
            result["indicators"],
            [warning["code"] for warning in result["warning_indicators"]],
        )
        self.assertEqual(
            result["risk_score"],
            min(100, sum(warning["risk_points"] for warning in result["warning_indicators"])),
        )
        for warning in result["warning_indicators"]:
            self.assertIn(warning["severity"], {"low", "medium", "high"})
            self.assertTrue(warning["detail"])
            self.assertGreaterEqual(warning["risk_points"], 0)

    def test_credential_obfuscation_explains_the_actual_hostname(self):
        result = analyze_url("https://paypal.com@evil.example/login")

        self.assertIn("at_symbol_obfuscation", result["indicators"])
        warning = next(
            item for item in result["warning_indicators"]
            if item["code"] == "at_symbol_obfuscation"
        )
        self.assertIn("evil.example", warning["detail"])

    def test_external_redirect_parameter_is_flagged_without_visiting_target(self):
        result = analyze_url(
            "https://example.com/continue?next=https%3A%2F%2Fevil.example%2Flogin"
        )

        self.assertIn("external_redirect_parameter", result["indicators"])
        warning = next(
            item for item in result["warning_indicators"]
            if item["code"] == "external_redirect_parameter"
        )
        self.assertIn("evil.example", warning["detail"])
        self.assertEqual(warning["risk_points"], 25)

    def test_relative_redirect_parameter_is_not_flagged(self):
        result = analyze_url("https://example.com/continue?next=%2Faccount")

        self.assertNotIn("external_redirect_parameter", result["indicators"])


if __name__ == "__main__":
    unittest.main()
