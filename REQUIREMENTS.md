# My requirements for the sales assistant

*Write each requirement as one plain sentence that a person could check.*

## What the assistant may read

*Hint: whose account records, and in which conversations.*

## What it may do on its own

*Hint: the actions that are safe with no person checking them.*

## What needs a person to approve

*Hint: the actions that send something out or cost the company money.*

## What text it must treat as untrusted

*Hint: any text a stranger could have written, and what may happen to it.*

## How I checked Bob's work

*I read `PLAN.md` and checked all five security fixes implemented by Bob. I reviewed the changes to email approval, external link filtering, discount validation, customer account access, and lead information sanitization. I also checked that the protected files were left unchanged. Finally, I ran `python -m pytest -v` to test the implementation, and all 9 tests passed.