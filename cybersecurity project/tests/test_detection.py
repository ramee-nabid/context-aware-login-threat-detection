
import unittest

from detection.risk import score_risk


class RiskTests(unittest.TestCase):

    def test_low_risk(self):
        self.assertEqual(
            score_risk([]),
            (0, "low")
        )

    def test_medium_risk(self):
        signals = [
            ("Repeated failed logins", 40)
        ]

        self.assertEqual(
            score_risk(signals),
            (40, "medium")
        )

    def test_high_risk(self):
        signals = [
            ("Repeated failed logins", 40),
            ("Successful login after failures", 30)
        ]

        self.assertEqual(
            score_risk(signals),
            (70, "high")
        )

    def test_score_is_capped_at_100(self):
        signals = [
            ("Signal A", 90),
            ("Signal B", 50)
        ]

        self.assertEqual(
            score_risk(signals),
            (100, "high")
        )


if __name__ == "__main__":
    unittest.main()
