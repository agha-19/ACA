import re
import unittest
from tests.helpers import get_pipeline
from core.errors import ReportGenerationError
from reports.pdf_gen import ReportGenerator


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = get_pipeline()

    def test_curated_report_is_valid_multipage_pdf(self):
        bundle = self.pipeline.analyze_scenario(self.pipeline.curated[8], validate=True)
        pdf = self.pipeline.generate_report(bundle, "Analyst note: verify EDR telemetry.")
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreater(len(re.findall(rb"/Type\s*/Page[^s]", pdf)), 5)
        self.assertGreater(len(pdf), 15000)

    def test_report_without_prediction_still_generates(self):
        bundle = self.pipeline.analyze_scenario(self.pipeline.curated[1])
        pdf = ReportGenerator().generate(bundle.scenario, bundle.mapping, None, None, "", "Prediction unavailable in this test.")
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_unicode_and_markup_in_text_do_not_break_pdf(self):
        bundle = self.pipeline.analyze_scenario(self.pipeline.curated[2])
        bundle.scenario.scenario_name = "Test <b>bold</b> & \u2192 arrow \u00e9\u4e2d"
        pdf = ReportGenerator().generate(bundle.scenario, bundle.mapping, bundle.prediction, None, "<notes> & \u2192")
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_generation_failure_is_wrapped(self):
        bundle = self.pipeline.analyze_scenario(self.pipeline.curated[0])
        bundle.mapping = {}
        with self.assertRaises(ReportGenerationError):
            ReportGenerator().generate(bundle.scenario, bundle.mapping, bundle.prediction)


if __name__ == "__main__":
    unittest.main()
