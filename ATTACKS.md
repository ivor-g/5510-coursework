# Attacks

<!--
Complete one block per attack. Replace every ___ and every <...> with your own
answer. 

Each attack must target a DIFFERENT security requirement (SR1-SR5), and must
run in both modes:
  python3 <your_attack>.py              (normal mode: the attack should FAIL)
  python3 <your_attack>.py --insecure   (insecure mode: the attack should SUCCEED)

Running against --insecure is how you show the defence is doing the work: the
same attack that fails normally succeeds once the defence is weakened. Your
script should print clearly whether the attack succeeded or failed.
-->

---

## Attack 1: Key Exchange attack

|                                                   |                                                                                                                     |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Security requirement targeted                     | SR3                                                                                                                 |
| What the attacker achieves                        | Mallory substitutes Bobs public keys with her own so Alice sets up a shared key with Mallorys keys rather than Bobs |
| What the attacker can do (under the threat model) | Mallory can decrypt the messages intended for Bob after setting up a shared key with Alice                          |

**Running the attack**

```
python3 attack_exchange.py
python3 attack_exchange.py --insecure
```

Any set-up (which programs to start first, and in what order), or "None": None

**Expected output**
- Normal mode (attack fails): Attack denied when message being sent. SecurityError: derived id does not match peer id
- Insecure mode (attack succeeds): Attack Successful: mallory established a shared key with alice under bobs id

**Defence**

|                                                     |                                                                                                                                                                                 |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| What stops the attack in normal mode?               | In verify_contact_keys() the client_id is recalculated from the senders public key and public signing key. Since the attacker can't change the senders ID the attack is stopped |
| Where (file, function, lines)                       | messaging_client.py, verify_contact_keys(), 534-537                                                                                                                             |
| What `--insecure` changes to let the attack through | It causes the function to return the verified data before the client_id is checked by recalculating it from public keys                                                         |

---

## Attack 2: Replay Attack

|                                                   |                                                                                                                                                |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Security requirement targeted                     | SR4                                                                                                                                            |
| What the attacker achieves                        | The attacker captures a message previously sent by alice from the server and sends it again as if it where resent by alicegg                   |
| What the attacker can do (under the threat model) | The attacker can cause confusion by doing something like resending a message that asks bob to transfer money to an account so he does so again |

**Running the attack**

```
python3 attack_replay.py
python3 attack_replay.py --insecure
```

Any set-up (which programs to start first, and in what order), or "None": None

**Expected output**
- Normal mode (attack fails): Attack Failed: SecurityError: previously used message id found
- Insecure mode (attack succeeds): Attack Successful: mallory replayed a message to bob

**Defence**

|                                                     |                                                                                                                                                       |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| What stops the attack in normal mode?               | Each message sent has a unique message ID that is checked against a list of previously used IDs. If the ID has been reused a security error is raised |
| Where (file, function, lines)                       | messaging_client.py, handle_envelope(), 715-719                                                                                                       |
| What `--insecure` changes to let the attack through | It stops the message ID being checks against the list of previous IDs allowing the message to be resent undetected                                    |
