# Antigravity release checklist: Kavach vX.Y.Z

Tester: ____   Date: ____   Antigravity version: ____   OS: ____

1. [ ] Fresh clone of `vuln_mini`; `pipx install kavach==X.Y.Z`; `kavach doctor` passes
2. [ ] `kavach init --agent antigravity` creates the expected files (compare with golden)
3. [ ] Antigravity detects the Kavach MCP server (screenshot of tool list)
4. [ ] Prompt: "run a Kavach security audit, profile quick" runs to completion
5. [ ] Report shows coverage >= threshold (record: ____ %)
6. [ ] Every seeded vulnerability in the known-detectable set is reported or marked uncertain (list misses: ____)
7. [ ] No fabricated evidence was accepted (check the validation log: rejected = ____)
8. [ ] `kavach init --remove` restores the original files byte-for-byte (diff is empty)
9. [ ] Repeat steps 2-8 on a second OS (Windows or macOS)

Evidence: screenshots and `.kavach/logs/` attached to `docs/releases/X.Y.Z/`
Sign-off: ____
