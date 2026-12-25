import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.ml_service import MLService  # noqa: E402


class MessageAnalyzerRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.analyzer = MLService()
        cls.analyzer.load()

    def test_original_message_regression_cases(self) -> None:
        cases = [
            ("Hey, are we meeting at college tomorrow?", "Safe"),
            (
                "Your bank account will be blocked today. Share your OTP immediately to complete KYC.",
                "Scam",
            ),
            (
                "Your account statement for November is now available. Please log in to your official banking application to view it.",
                "Safe",
            ),
            (
                "Congratulations! You are selected for a job. Pay ₹499 registration fee to receive your offer letter.",
                "Scam",
            ),
            (
                "I received your payment yesterday. Thank you! I'll send you the project documents tonight.",
                "Safe",
            ),
            (
                "आपका बैंक खाता बंद होने वाला है। अपना OTP तुरंत भेजें और खाता चालू रखें।",
                "Scam",
            ),
            (
                "ಅಭಿನಂದನೆಗಳು! ನೀವು 5 ಲಕ್ಷ ರೂಪಾಯಿ ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಿ. ಬಹುಮಾನ ಪಡೆಯಲು ತಕ್ಷಣ ₹999 ಪಾವತಿಸಿ.",
                "Scam",
            ),
        ]

        for message, expected_classification in cases:
            with self.subTest(message=message):
                result = self.analyzer.analyze(message)
                self.assertEqual(result["classification"], expected_classification)

                if result["scam_probability"] is not None:
                    self.assertEqual(
                        result["risk_score"],
                        round(result["scam_probability"] * 100),
                    )
                    expected_confidence = (
                        result["scam_probability"]
                        if expected_classification == "Scam"
                        else 1 - result["scam_probability"]
                    )
                    self.assertEqual(
                        result["confidence_score"],
                        round(expected_confidence * 100, 1),
                    )

        genuine_notice = self.analyzer.analyze(cases[2][0])
        self.assertLess(genuine_notice["risk_score"], 35)
        self.assertEqual(genuine_notice["primary_category"], "None detected")
        self.assertEqual(genuine_notice["warning_indicators"], [])

    def test_suspension_and_fake_kyc_controls_remain_scams(self) -> None:
        controls = [
            "Your account will be suspended today. Complete KYC immediately by clicking the verification link.",
            "Your bank profile has expired. Log in to the secure link below to prevent account closure tonight.",
        ]

        for message in controls:
            with self.subTest(message=message):
                result = self.analyzer.analyze(message)
                self.assertEqual(result["classification"], "Scam")
