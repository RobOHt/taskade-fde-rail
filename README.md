# Taskade FDE Rail, replaced

**[Go to Loose Wires](https://github.com/RobOHt/loose-wires)**, which replaces this repository.

I published this on December 22, 2026. It modelled Taskade's scripts in my own code and never ran them, so its 60 cases show that my model agrees with itself and nothing more. On December 24 I ran Taskade's real code and their product instead. This is what was left of the four patches.

| Patch | What I found when I ran it |
| --- | --- |
| [01, app-kit-template](patches/01-app-kit-template-503e574.patch) | It fails 13 of the 23 checks that [pull request #7](https://github.com/taskade/app-kit-template/pull/7) added. That pull request passes all of them, so use it instead |
| [02, mcp](patches/02-taskade-mcp-07eb164.patch) | The change to `gen-taskade-mcp-tools-v2.ts` is right. The other changes repeat pull requests that were open already. [The new patch](https://github.com/RobOHt/loose-wires/blob/main/patches/mcp-v2-generator.patch) holds only the fix, with tests |
| [03, temporal-parser](patches/03-temporal-parser-c2d4075.patch) | [Pull request #28](https://github.com/taskade/temporal-parser/pull/28) covers the same issue |
| [04, integrations](patches/04-taskade-integrations-be3d6c9.patch) | Small extra checks, not fixes. The n8n part has since moved to [its own repository](https://github.com/taskade/n8n-nodes-taskade) |

The old page forwards to the new one. The code is still here for the record.
