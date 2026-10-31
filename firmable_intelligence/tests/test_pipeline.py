import json, tempfile, unittest
from pathlib import Path
from firmable_intelligence.firmable.pipeline import run

class PipelineTests(unittest.TestCase):
    def test_pipeline_outputs(self):
        sample = [{"ip_str":"1.2.3.4", "port":22, "hostnames":["app.example.com"], "domains":["example.com"],
                   "timestamp":"2026-10-26T11:00:00", "transport":"tcp", "org":"Example Hosting", "opts":{},
                   "ssh":{"kex":{"kex_algorithms":["diffie-hellman-group14-sha1"]}}}]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/"input.json"; source.write_text(json.dumps(sample))
            report = run(str(source), str(Path(tmp)/"out"))
            self.assertEqual(report["records_read"], 1)
            self.assertEqual(report["resolved_accounts"], 1)
            insights = json.loads((Path(tmp)/"out"/"account_insights.json").read_text())
            self.assertTrue(any(x["type"] == "internet_facing_remote_access" for x in insights))

if __name__ == "__main__": unittest.main()
