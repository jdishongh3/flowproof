import unittest
from pathlib import Path

from flowproof.ingest import analyze_semantic_bandwidth, ingest_dict, ingest_file
from flowproof.models import Confidentiality, Integrity

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestMultiFormatIngestor(unittest.TestCase):
    def test_ingests_5server_enterprise_mcp_and_classifies_capabilities(self) -> None:
        eco = ingest_file(EXAMPLES / "enterprise_5server_mcp.json")
        self.assertEqual(eco.source_format, "mcp-multi-server")
        self.assertEqual(len(eco.servers()), 5)
        self.assertEqual(len(eco.tools), 13)

        by_name = eco.by_name()
        self.assertEqual(by_name["read_vault_credentials"].capabilities.produces_confidentiality, Confidentiality.SECRET)
        self.assertEqual(by_name["query_customer_pii"].capabilities.produces_confidentiality, Confidentiality.CONFIDENTIAL)
        self.assertEqual(by_name["read_github_issue"].capabilities.produces_integrity, Integrity.UNTRUSTED)
        self.assertTrue(by_name["send_external_email"].capabilities.is_external_egress)
        self.assertTrue(by_name["run_shell_command"].capabilities.is_shell_exec)
        self.assertTrue(by_name["save_agent_memory"].capabilities.is_memory_write)
        self.assertTrue(by_name["extract_ticket_enum"].capabilities.is_airlock_endorser)
        self.assertLess(by_name["extract_ticket_enum"].capabilities.semantic_bandwidth_score, 0.2)

    def test_ingests_openai_anthropic_and_openapi_formats(self) -> None:
        openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": "read_vault_secret",
                    "description": "Reads API signing secret from Vault.",
                    "parameters": {"type": "object", "properties": {"id": {"type": "string"}}},
                },
            }
        ]
        eco_oai = ingest_dict(openai_tools, name_fallback="oai")
        self.assertEqual(eco_oai.source_format, "openai-tools")
        self.assertEqual(eco_oai.tools[0].capabilities.produces_confidentiality, Confidentiality.SECRET)

        anthropic_tools = [
            {
                "name": "read_inbound_email",
                "description": "Fetch raw inbound email HTML.",
                "input_schema": {"type": "object", "properties": {"id": {"type": "string"}}},
            }
        ]
        eco_ant = ingest_dict(anthropic_tools, name_fallback="ant")
        self.assertEqual(eco_ant.source_format, "anthropic-tools")
        self.assertEqual(eco_ant.tools[0].capabilities.produces_integrity, Integrity.UNTRUSTED)

        eco_oa = ingest_file(EXAMPLES / "sample_openapi_tools.json")
        self.assertEqual(eco_oa.source_format, "openapi-3")
        self.assertEqual(len(eco_oa.tools), 3)

    def test_semantic_bandwidth_distinguishes_strict_enum_from_free_text(self) -> None:
        strict_score, strict_w = analyze_semantic_bandwidth(
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "code": {"type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3},
                    "tier": {"type": "string", "enum": ["A", "B"]},
                },
            }
        )
        loose_score, loose_w = analyze_semantic_bandwidth(
            {
                "type": "object",
                "properties": {"body": {"type": "string"}, "notes": {"type": "string"}},
            }
        )
        self.assertLess(strict_score, 0.15)
        self.assertEqual(strict_w, ())
        self.assertGreater(loose_score, 0.9)
        self.assertIn("open_additional_properties", loose_w)


if __name__ == "__main__":
    unittest.main()
