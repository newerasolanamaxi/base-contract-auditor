"""Source fetching: parsing both explorer payloads, and address hygiene."""

import json
import os
import unittest

from baseaudit import fetch


SOURCIFY_PAYLOAD = {
    "sources": {
        "contracts/Vault.sol": {"content": "pragma solidity 0.8.24;\ncontract Vault {}\n"},
        "@openzeppelin/utils/Context.sol": {"content": "pragma solidity 0.8.24;\ncontract Context {}\n"},
    },
    "compilation": {"compilerVersion": "0.8.24+commit.e11b9ed9"},
    "proxyResolution": {"isProxy": False, "implementations": []},
    "stdJsonOutput": {"contracts": {"contracts/Vault.sol": {"Vault": {}}}},
}


class AddressTests(unittest.TestCase):
    def test_accepts_a_checksummed_address(self):
        self.assertEqual(
            fetch.normalise_address("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        )

    def test_rejects_bad_input(self):
        for bad in ("", "0x123", "833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "0xZZ3589fCD6eDb6E08f4c7C32D4f71b54bdA02913"):
            with self.subTest(value=bad):
                with self.assertRaises(fetch.FetchError):
                    fetch.normalise_address(bad)


class SourcifyParsing(unittest.TestCase):
    def test_parses_sources_and_compiler(self):
        original = fetch._get
        fetch._get = lambda url, timeout=30, attempts=3: (200, json.dumps(SOURCIFY_PAYLOAD))
        try:
            contract = fetch.fetch_sourcify("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453)
        finally:
            fetch._get = original
        self.assertEqual(contract.source, "sourcify")
        self.assertEqual(contract.compiler, "0.8.24+commit.e11b9ed9")
        self.assertEqual(len(contract.sources), 2)
        self.assertEqual(contract.chain_name, "Base")

    def test_404_becomes_a_fetch_error(self):
        original = fetch._get
        fetch._get = lambda url, timeout=30, attempts=3: (404, "{}")
        try:
            with self.assertRaises(fetch.FetchError):
                fetch.fetch_sourcify("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453)
        finally:
            fetch._get = original


class EtherscanParsing(unittest.TestCase):
    def test_standard_json_input_is_unwrapped(self):
        standard = {"sources": {"src/Box.sol": {"content": "pragma solidity 0.8.24;\ncontract Box {}\n"}}}
        payload = {
            "status": "1",
            "result": [{
                "SourceCode": "{" + json.dumps(standard) + "}",
                "CompilerVersion": "v0.8.24+commit.e11b9ed9",
                "ContractName": "Box",
            }],
        }
        original = fetch._get
        fetch._get = lambda url, timeout=30, attempts=3: (200, json.dumps(payload))
        try:
            contract = fetch.fetch_etherscan("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453, api_key="test")
        finally:
            fetch._get = original
        self.assertEqual(contract.source, "etherscan")
        self.assertEqual(list(contract.sources), ["src/Box.sol"])

    def test_missing_key_is_reported(self):
        original = os.environ.pop("ETHERSCAN_API_KEY", None)
        original_base = os.environ.pop("BASESCAN_API_KEY", None)
        try:
            with self.assertRaises(fetch.FetchError):
                fetch.fetch_etherscan("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453)
        finally:
            if original:
                os.environ["ETHERSCAN_API_KEY"] = original
            if original_base:
                os.environ["BASESCAN_API_KEY"] = original_base


@unittest.skipUnless(os.environ.get("BASEAUDIT_LIVE") == "1", "set BASEAUDIT_LIVE=1 to run network checks")
class LiveBaseMainnet(unittest.TestCase):
    def test_fetches_a_verified_base_contract(self):
        contract = fetch.fetch_sourcify("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453)
        self.assertTrue(contract.sources)
        self.assertTrue(contract.compiler)


if __name__ == "__main__":
    unittest.main()
