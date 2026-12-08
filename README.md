# Secure Messaging System: README

<!--
HOW TO COMPLETE THIS FILE
- Replace every ___ with your own answer. 
- Keep answers short: one or two sentences is usually enough.
- "Where" means the file, the function, and the line numbers, e.g. messaging_client.py, protect_message, lines 120-138
  Check the line numbers are correct in the version you submit.
- If you have not fully met a requirement, say so and explain what is missing.
-->

---

## 1. Keys

List every key or key pair your system uses, one per row. The first row is a
worked example showing the level of detail expected; replace it with your own.

| Key                                | Algorithm | Long-term or short-term? | Held by                                                                       | Used for                                                                                                      | Created in (file, function, lines)                         |
| ---------------------------------- | --------- | ------------------------ | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| Per user key pair for key exchange | X25519    | Long-term                | Each user (private); Others hold the public half                              | Deriving diffie-hellman shared keys                                                                           | messaging_client.py, create_identity, lines 298-300        |
| signing key pair                   | Ed25519   | Long-term                | Each user (private); Others hold the public half                              | Signing (private), verifying (public)                                                                         | messaging_client.py, create_identity, lines 302-304        |
| shared key                         | HKDF      | Long-term                | Derived by each user from their x25519 private key and their peers public key | Encrypting plaintext messages using AESGCM                                                                    | messaging_client.py, agree_key, lines 570-601              |
| server certificate key pair        | rsa       | Long-term                | Server                                                                        | Private key signs the certificate signing request and the public key is used for authenticating the signature | messaging_server.py, create_server_cert, lines 286 and 306 |
| root certificate key pair          | rsa       | long-term                | Server                                                                        | private key signs the root servers own certificate, public key is used to authenticate the signature          | messaging_server.py, create_root_cert, lines 355-356       |
This is only an example of the detail and format expected, not a suggested design.

---

## 2. Security requirements

For each requirement, explain in one or two sentences how your design meets it, then point to the code that does it. 
If you did not fully meet it, say what is missing instead.

### SR1: Secure channel to the server
> Traffic between a client and the server is confidential and cannot be modified undetected, and a client can tell it is talking to the genuine server rather than an impostor.

|                               |                                                                                                              |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------ |
| How your design meets this    | The client verifies it is talking to the actual server via a server certificate linked to a root certificate |
| Where (file, function, lines) | messaging_client.py, server_options, line 400<br>messaging_server.py, setup_server_security, lines 225-266   |

### SR2: The server can authenticate a client
> A user cannot make requests as another user.

|                               |                                                                                                                                                                                                                                     |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| How your design meets this    | Each request to the server is signed and the server verifies that the sender is the same user that signature belongs to<br>The users ID is derived from the public key and public signing key, the public key bytes are also signed |
| Where (file, function, lines) | messaging_client.py, auth_headers, lines 422-427<br>messaging_server.py, get_caller, lines 452-509<br>messaging_server.py, check_registration, lines 641-664                                                                        |

### SR3: Two clients establish a shared secret key
> Two clients can establish a shared secret key that the server, and anyone else, cannot learn.

|                               |                                                                                                                                                                                     |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| How your design meets this    | Each user has a key pair and sends the other user their public key which is then exchange with the recipients private key. The keys are exchanged and used to generate a shared key |
| Where (file, function, lines) | messaging_client.py, agree_key, lines 553-637                                                                                                                                       |

### SR4: Two clients can authenticate each other
> Each client can verify the identity of the other.

|                               |                                                                                                                                                                                                                                                                                                                                   |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| How your design meets this    | The recipient checks that the senders public key is signed with the private signing key associated with the public signing key sent with the message<br>The clients id is derived from their public key and public signing key so it can be rederived on the recipients side from those 2 keys and checked against the senders ID |
| Where (file, function, lines) | messaging_client.py, verify_contact_keys, lines 510-537                                                                                                                                                                                                                                                                           |

### SR5: Message confidentiality and integrity
> Message contents are confidential and their integrity is protected against both a network attacker and a curious server. Only the two clients, and not the server, can read or alter the message contents undetected.

|                               |                                                                                                       |
| ----------------------------- | ----------------------------------------------------------------------------------------------------- |
| How your design meets this    | The messages text is encrypted with aesgcm using a shared key which the server doesn't have access to |
| Where (file, function, lines) | messaging_client.py, unprotect_message, lines 763-775                                                 |

---
