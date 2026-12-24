# Incident report: SSH brute-force attempts on host LabSZ

## Summary
Ten IP addresses each made more than 5 failed SSH logins, as counted by `detector.py`. None of these addresses has a successful login in the log analysed.

- **Severity:** Medium. Sustained password guessing, much of it against `root`, with no success seen.
- **Verdict:** True positive (attempted attack, no evidence of compromise).
- **MITRE ATT&CK:** T1110.001, Brute Force: Password Guessing.

## Data and method
- Source: `OpenSSH_2k.log` from the public LogHub dataset (https://github.com/logpai/loghub/tree/master/OpenSSH).
- Period covered: 10 December, 06:55:46 to 11:04:45. The log records no year or time zone.
- Rule: more than 5 failed password attempts from one IP across the whole file. A `message repeated N times` line counts as N attempts.
- The success check was done separately from `detector.py`.

## Top three attackers

| IP address | Failed logins | Usernames | First to last failure | Attempts on root |
|---|---|---|---|---|
| 183.62.140.253 | 286 | 10 | 10:54:29 to 11:04:43 | 276 |
| 187.141.143.180 | 80 | 28 | 09:12:48 to 09:20:02 | 46 |
| 103.99.0.122 | 46 | 19 | 09:11:21 to 11:04:45 | 6 |

- **183.62.140.253** is mainly guessing the `root` password, at high speed.
- **187.141.143.180** targets `root` and also tries many other names.
- **103.99.0.122** tries common account names such as `admin`, `root`, `user` and `support`.

## Evidence
First matching line for each of the top three:

```
Dec 10 10:54:29 LabSZ sshd[24868]: Failed password for invalid user zhangyan from 183.62.140.253 port 33521 ssh2
Dec 10 09:12:48 LabSZ sshd[24503]: Failed password for root from 187.141.143.180 port 33314 ssh2
Dec 10 09:11:21 LabSZ sshd[24439]: Failed password for invalid user admin from 103.99.0.122 port 55177 ssh2
```

## Other flagged addresses

| IP address | Failed logins |
|---|---|
| 112.95.230.3 | 26 |
| 5.188.10.180 | 17 |
| 185.190.58.151 | 17 |
| 123.235.32.19 | 7 |
| 119.4.203.64 | 6 |
| 5.36.59.76 | 6 |
| 106.5.5.195 | 6 |

## Successful logins
The log has one accepted password: user `fztu` from 119.137.62.142 at 09:32:20. That address is not among the flagged ones and has no failed password lines. This alone does not prove the login was legitimate; the account owner should confirm it.

## Recommended actions
1. Block the ten addresses at the firewall.
2. Disable SSH password login for `root`.
3. Use key-based authentication.
4. Rate-limit repeated failures, for example with fail2ban.
5. Confirm the `fztu` login with its owner.
6. Escalate to L2 if any attacking address later logs in successfully.

## Fix made during testing
The first version counted a `message repeated 5 times` line as one failure, which missed 5.36.59.76 and 106.5.5.195. The script now reads the repeat count.

## Limitations of the detector
- **No time window.** Slow failures over a long period are treated the same as a burst.
- **Per-IP counting only.** An attacker spreading attempts across many addresses can stay under the threshold.
- **No success check.** The script does not look for `Accepted password`.
- **Threshold not tuned.** The value of 5 is a starting choice and has not been tested against normal user behaviour.
