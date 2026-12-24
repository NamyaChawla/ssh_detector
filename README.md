# SSH brute-force detector

A small Python script that reads an SSH server log and flags IP addresses with more than 5 failed password attempts. It also counts the attempts hidden in `message repeated N times` lines.

## How to run
1. Download `OpenSSH_2k.log` from the LogHub dataset: https://github.com/logpai/loghub/tree/master/OpenSSH
2. Put it in the same folder as `detector.py`.
3. Run `python3 detector.py`.

## Sample output
```
ALERT 183.62.140.253: 286 failed logins, 10 usernames tried
ALERT 187.141.143.180: 80 failed logins, 28 usernames tried
ALERT 103.99.0.122: 46 failed logins, 19 usernames tried
```
