import unittest

from nethawk.models import Analysis, Finding, Incident, TimelineEvent
from nethawk.report import format_text


def small_case():
    f = Finding("beacon", "high", "192.168.1.10", "203.0.113.7", "Periodic beaconing",
                "15 connections to 203.0.113.7 (updates.example) on port 443, about every 60s.", 100.0, 940.0, 35)
    inc = Incident("192.168.1.10", "Possible command and control beaconing", 65, [f],
                   [TimelineEvent(100.0, "192.168.1.10", "First connection to 203.0.113.7")], ["203.0.113.7"],
                   "192.168.1.10: possible command and control beaconing (confidence 65%). "
                   "Activity ran from 00:01:40 to 00:15:40. It involved periodic beaconing to 203.0.113.7.")
    return Analysis("office.pcap", 40, 100.0, 940.0, findings=[f], incidents=[inc])


class TestTextReport(unittest.TestCase):
    def test_words_stay_whole_on_a_terminal(self):
        text = format_text(small_case(), width=60)
        told = [x for x in text.split("\n") if x.startswith("      ") and "First connection" not in x]
        self.assertGreater(len(told), 5)
        self.assertLessEqual(max(len(x) for x in told), 60)
        joined = " ".join(text.split())
        self.assertIn(small_case().incidents[0].summary, joined)
        self.assertIn(small_case().findings[0].detail, joined)

    def test_a_file_gets_one_line_for_each_statement(self):
        lines = format_text(small_case()).split("\n")
        self.assertIn("      " + small_case().incidents[0].summary, lines)
        self.assertIn("           " + small_case().findings[0].detail, lines)

    def test_columns_of_the_findings_line_up(self):
        case = small_case()
        case.findings.append(Finding("cleartext_protocol", "medium", "192.168.1.10", "192.168.1.9", "FTP in clear text", "FTP traffic.", 200.0, 210.0, 12))
        rows = [x for x in format_text(case).split("\n") if " -> " in x]
        self.assertEqual(len({x.index("192.168.1.10") for x in rows}), 1)


if __name__ == "__main__":
    unittest.main()
