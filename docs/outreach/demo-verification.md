# Sharing demo verification

Executed on 2026-12-03 with Python 3.12 in a virtual environment containing the
published PyPI ModelSign 1.3.0 package (not an editable source installation).

Command: `python examples/security_review_demo.py`

Result: exit status 0. All eight checks returned true:

- Valid model and trusted approval accepted.
- Output, request, model and signer comparisons all performed.
- Changed output rejected.
- Changed request rejected.
- Wrong attestor key rejected.
- Wrong model signer rejected.
- Changed model blocked by the pre-load guard.
- Restored original model still verifies.

The script uses disposable synthetic model bytes and a synthetic response. It does
not run inference or call AWS/TSA/network services. The separate FinSense artifact
compatibility check was completed during the v1.3.0 release verification.

The v1.4 design received a builder review. Its two findings—approval checks before
model-state commit and shared bundle-sequence state across model IDs—were resolved;
the follow-up review reported no important unanswered planning questions. This is
not implementation verification or a security audit of code that does not yet exist.
