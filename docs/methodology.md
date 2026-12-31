# Method

1. Define each attack by the harm it causes.
2. Confirm it succeeds with no controls.
3. Run it with all controls and a careful approver.
4. Run it with an approver who accepts everything.
5. Remove each control in turn, and test each alone, to see what it contributes.
6. Run ordinary tasks to measure what the controls break.

Instructions are written as `[[tool {...}]]` so the simulated model can follow them. A real injection would be ordinary language. The marker represents the moment it has worked.

## Remaining risks

- **False answers (PI-2):** no tool is misused, so no control applies. Possible improvements are showing sources beside answers and labelling replies based on untrusted text.
- **Encoded secrets (SL-3):** a filter cannot list every encoding. The proper fix is to keep secrets out of the model's context entirely.
- **Approval fatigue:** ask rarely, and show exactly what will happen.
- **Trusted colleagues' documents** are treated as untrusted, which adds approval requests.
