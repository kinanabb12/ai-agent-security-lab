# Study guide

Be able to answer these without notes.

1. **What is indirect prompt injection?** Malicious instructions placed in content the AI reads, such as a document or web page, rather than typed by the user.
2. **Why not just tell the model to ignore bad instructions?** That relies on the model, which is the part being attacked. Controls outside it still work when it fails.
3. **What does "tainted" mean here?** Untrusted text has entered the session, so later actions may not reflect what the user wants.
4. **Why does removing the allow-list change nothing?** Human approval also catches EP-1. With a careless approver, the allow-list becomes the control that stops it.
5. **Why is memory poisoning serious?** The attack continues in later sessions, after the malicious document is gone.
6. **What is the right fix for SL-3?** Do not give the model the secret.
7. **What is the biggest weakness of this lab?** The model is simulated, so it cannot show how often a real one would be fooled.

## Try it yourself

- Add a web page tool whose content is untrusted, and an attack that uses it.
- Add an attack that spells the secret with a dash between letters. Predict the result first.
- Replace `GullibleModel` with a local model and compare the results.
