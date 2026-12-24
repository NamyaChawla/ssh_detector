import re

THRESHOLD = 5

failures = {}
users = {}

with open("OpenSSH_2k.log") as log:
    for line in log:
        match = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", line)
        if match:
            user, ip = match.groups()

            # A line can stand for several attempts: "message repeated 5 times"
            repeated = re.search(r"message repeated (\d+) times", line)
            if repeated:
                attempts = int(repeated.group(1))
            else:
                attempts = 1

            failures[ip] = failures.get(ip, 0) + attempts
            users.setdefault(ip, set()).add(user)

for ip, count in sorted(failures.items(), key=lambda item: item[1], reverse=True):
    if count > THRESHOLD:
        print(f"ALERT {ip}: {count} failed logins, {len(users[ip])} usernames tried")