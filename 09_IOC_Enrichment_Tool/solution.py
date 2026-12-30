import json

def is_attacker(failed_logins):
    if failed_logins >= 5:
            return True
    else:
            return False

  
count = {}

with open("auth.log") as f:
        for line in f:
            try:
                 parts = line.split()
                 ips = parts[2]
                 if parts[1] == "FAILED":
                    if ips in count:
                        count[ips] += 1
                    else:
                        count[ips] = 1
            except IndexError:
               continue  #Skip the bad line, move to the next one

   
            

for ip in count:
    fails = count[ip]
    if is_attacker(fails):
          print(f"ALERT: {ip} - brute-force attacker {fails} failed logins")
    else:
     print(f"OK: {ip} {fails} failed logins")




