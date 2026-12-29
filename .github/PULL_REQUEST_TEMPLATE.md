## Summary
Briefly describe the changes in this pull request.

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Security hardening
- [ ] Documentation / Governance
- [ ] Refactoring / Performance

## Verification Checklist
- [ ] `npm run build` passes with zero TypeScript / Vite errors
- [ ] `cargo test --lib --manifest-path src-tauri/Cargo.toml` passes
- [ ] No hardcoded credentials, real IPs/emails, or local absolute paths (`file:///...`) introduced
- [ ] Sensitive inputs/outputs remain redacted and encrypted at rest
