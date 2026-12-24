"""Parser behaviour: offsets, comments, structure."""

import os
import unittest

from baseaudit import solidity

HERE = os.path.dirname(os.path.abspath(__file__))

SOURCE = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IToken { function transfer(address to, uint256 amount) external returns (bool); }

contract Vault is Ownable, ReentrancyGuard {
    using SafeERC20 for IToken;
    mapping(address => uint256) private balances;
    uint256 public totalSupply;
    address public immutable token;
    uint256[] internal history;
    string public note = "a { brace and a // comment inside a string";

    constructor(address token_) { token = token_; }

    function deposit(uint256 amount) external nonReentrant returns (uint256) {
        balances[msg.sender] += amount;
        totalSupply += amount;
        return amount;
    }
}
"""


class StripTests(unittest.TestCase):
    def test_length_is_preserved(self):
        raw = SOURCE
        stripped = solidity.strip_comments_and_strings(raw)
        self.assertEqual(len(raw), len(stripped))

    def test_comments_and_strings_are_blanked(self):
        raw = "uint256 a = 1; // secret\n/* block */ string s = \"hello\";"
        stripped = solidity.strip_comments_and_strings(raw)
        self.assertNotIn("secret", stripped)
        self.assertNotIn("block", stripped)
        self.assertNotIn("hello", stripped)
        self.assertIn("uint256 a = 1;", stripped)

    def test_braces_inside_strings_do_not_break_structure(self):
        parsed = solidity.parse("Vault.sol", SOURCE)
        names = [c.name for c in parsed.contracts]
        self.assertEqual(names, ["IToken", "Vault"])


class StructureTests(unittest.TestCase):
    def setUp(self):
        self.parsed = solidity.parse("Vault.sol", SOURCE)
        self.contract = [c for c in self.parsed.contracts if c.name == "Vault"][0]

    def test_bases(self):
        self.assertEqual(self.contract.bases, ("Ownable", "ReentrancyGuard"))

    def test_state_variables(self):
        found = {sv.name: sv for sv in self.contract.state_vars}
        self.assertEqual(set(found), {"balances", "totalSupply", "token", "history", "note"})
        self.assertTrue(found["history"].is_dynamic_array)
        self.assertTrue(found["token"].is_immutable)
        self.assertEqual(found["balances"].visibility, "private")

    def test_functions_and_modifiers(self):
        deposit = self.contract.function("deposit")
        self.assertIsNotNone(deposit)
        self.assertEqual(deposit.visibility, "external")
        self.assertIn("nonReentrant", deposit.modifiers)
        self.assertTrue(deposit.has_body)
        self.assertIn("balances[msg.sender] += amount", deposit.body)

    def test_line_numbers_are_real(self):
        deposit = self.contract.function("deposit")
        line = self.parsed.line_of(deposit.offset)
        self.assertIn("function deposit", SOURCE.splitlines()[line - 1])

    def test_statements(self):
        deposit = self.contract.function("deposit")
        texts = [text.strip() for _, text in solidity.statements(deposit.body)]
        self.assertEqual(len(texts), 3)

    def test_params_list(self):
        params = solidity.params_list("address to, uint256 amount, bytes calldata data")
        self.assertEqual(params, [("address", "to"), ("uint256", "amount"), ("bytes calldata", "data")])

    def test_fixture_parses_without_crashing(self):
        fixtures = os.path.join(HERE, "fixtures")
        count = 0
        for root, _dirs, names in os.walk(fixtures):
            for name in names:
                if not name.endswith(".sol"):
                    continue
                with open(os.path.join(root, name), encoding="utf-8") as handle:
                    parsed = solidity.parse(name, handle.read())
                self.assertTrue(parsed.contracts, name)
                count += 1
        self.assertGreaterEqual(count, 25)


if __name__ == "__main__":
    unittest.main()
