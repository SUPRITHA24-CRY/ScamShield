import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import get_feedback_stats  # noqa: E402
from app.schemas import FeedbackStatsResponse  # noqa: E402


class FeedbackStatsTests(unittest.TestCase):
    def test_returns_explicit_unavailable_response_without_database(self):
        async def get_response():
            with patch(
                "app.main.db_manager.get_feedback_stats",
                new_callable=AsyncMock,
                return_value=None,
            ):
                return await get_feedback_stats(user_id=None)

        response = asyncio.run(get_response())
        self.assertIsInstance(response, FeedbackStatsResponse)
        self.assertFalse(response.db_available)
        self.assertEqual(response.total_feedback, 0)
        self.assertTrue(response.note)

    def test_returns_aggregate_counts_without_raw_feedback(self):
        counts = {
            "total_feedback": 4,
            "helpful_count": 2,
            "correction_count": 2,
            "corrected_to_scam": 1,
            "corrected_to_safe": 1,
        }

        async def get_response():
            with patch(
                "app.main.db_manager.get_feedback_stats",
                new_callable=AsyncMock,
                return_value=counts,
            ):
                return await get_feedback_stats(user_id=None)

        response = asyncio.run(get_response())
        self.assertTrue(response.db_available)
        self.assertEqual(response.total_feedback, 4)
        self.assertEqual(response.corrected_to_scam, 1)
        self.assertFalse(hasattr(response, "comments"))


if __name__ == "__main__":
    unittest.main()
