import os
import unittest
from unittest.mock import patch

import matplotlib.pyplot as plt


class ReportChartTests(unittest.TestCase):
    def test_bar_positions_are_distinct_for_identical_truncated_labels(self):
        with patch.dict(os.environ, {"GATEWAY_API_KEY": "test-api-key"}):
            from mcp_gateway.report_generator import create_chart_image

        prefix = "A" * 25
        data = {
            "aggregations": {
                "rules": {
                    "buckets": [
                        {"key": prefix + " second", "doc_count": 9},
                        {"key": prefix + " first", "doc_count": 2},
                    ]
                }
            }
        }

        def check_chart(*args, **kwargs):
            ax = plt.gca()
            bars = ax.patches
            self.assertEqual([bar.get_width() for bar in bars], [2, 9])
            self.assertEqual(
                [bar.get_y() + bar.get_height() / 2 for bar in bars],
                [0, 1],
            )
            self.assertEqual(
                [tick.get_text() for tick in ax.get_yticklabels()],
                [prefix + "...", prefix + "..."],
            )

        self.addCleanup(plt.close, "all")
        with patch.object(plt, "savefig", side_effect=check_chart) as savefig:
            create_chart_image(data, "rules", {"type": "bar"})
        savefig.assert_called_once()
