# Security processes

What people do, where the software cannot decide. The commands and pages named here exist;
the lab has no real operators, so the processes have not been exercised by a team.

## An operator lost their second factor

The danger is somebody else asking. So the person proves who they are as well as at
enrolment, and the request never comes only through a channel the attacker may hold.

1. The operator contacts the administrator who invited them, not by replying to a message.
2. The administrator **calls back** on the number or meets them in the place recorded at
   enrolment, and checks two things that are not in the account (for example an employee
   number, and a colleague who confirms it). An email or chat alone is never enough.
3. A second administrator agrees. For a platform administrator, two others must.
4. The administrator presses *Log out everywhere* for the member (Identity, Members).
5. In Keycloak, they delete the old one-time code, set *Configure OTP* and *Update
   Password* as required actions, and give a temporary password by voice.
6. The operator logs in, enrols a new code, and checks *Your account* for sessions they do
   not recognise. Both administrators note date, checks and names in the incident log.

If the checks fail, or the operator did not ask: disable the account in Keycloak (console
sessions end within 5 minutes; *Log out everywhere* ends them at once) and open an incident.

## How soon vulnerabilities are fixed

Counted from the day a fix is available, for our code, dependencies and images.

| Severity | Internet-facing or known to be exploited | Otherwise |
|---|---|---|
| Critical | 48 hours | 7 days |
| High | 7 days | 30 days |
| Medium | 30 days | 90 days |
| Low | Next release | Next release |

- `dev.py deps` fails the build on a critical finding that has a fix, so nothing is
  released with one.
- Without a fix: write down the exposure and what reduces it within the same time, and look
  again weekly.
- An exception names the finding, the reason, who accepted it, and the day it ends (90 days
  at most).

## Sessions

Five per person, 30 minutes idle, 8 hours at most
([ADR 0024](../adr/0024-operator-passwords-and-sessions.md)).
