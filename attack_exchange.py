import messaging_client as mc
import messaging_server as ms
import argparse
import threading 
import os
from http.server import ThreadingHTTPServer

def start_server():
    httpd = ThreadingHTTPServer(("localhost", 0), ms.Handler)
    httpd = ms.setup_server_security(httpd, "localhost")
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, httpd.server_address[1]


def main():    
    # remove previous state files to allow new key establishment
    if os.path.exists("alice.json"):
        os.remove("alice.json")
    if os.path.exists("bob.json"):
        os.remove("bob.json")
    if os.path.exists("mallory.json"):
        os.remove("mallory.json")

    # take insecure argument in so it can be passed into messaging_client
    parser = argparse.ArgumentParser(description="Key Exchange Attack")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    # start the server and get the port
    httpd, port = start_server()

    # create client objects for alice, bob and mallory
    alice = mc.MessagingClient("localhost", port, "alice.json", "Alice", args.insecure)
    bob = mc.MessagingClient("localhost", port, "bob.json", "Bob", args.insecure)
    mallory = mc.MessagingClient("localhost", port, "mallory.json", "Mallory", args.insecure)

    # connect clients to messaging server
    alice.connect()
    bob.connect()
    mallory.connect()

    # get the original lookup function
    lookup = ms.ROUTES[("GET", "/lookup/")]
    
    # wrap the original function to add malicious code
    def malicious_lookup(req):
        record = lookup(req) # call original function to get normal data
 
        if req.arg == bob.client_id: # if bobs id
            record["public_info"] = mallory.public_info() # replace bobs key info with mallorys
        # this get the target to establish a shared secret with mallory using mallorys legitimate private key

        return record

    # replace the original function with malicious one
    ms.ROUTES[("GET", "/lookup/")] = malicious_lookup

    # send message to bob to start key agreement process
    try:
        alice.send_message(bob.client_id, "hello bob")
    except mc.SecurityError as error:
        print(f"Attack denied when message being sent. SecurityError: {error}")
        exit()

    # get the envelope sent to bob that holds the key agreement information
    envelopes = ms.MAILBOXES[bob.client_id]
    agreement = None
    for envelope in envelopes:
        if envelope.get("message_type") == "key_agreement":
            agreement = envelope
            break

    # if there was no key agreement envelope, exit program
    if not agreement:
        print("key agreement envelope not found")
        exit()

    # create a shared key between alices private key and mallorys public key
    shared = alice.private_key.exchange(mallory.private_key.public_key())

    # derive a diffie-hellman shared secret from the shared key 
    # using the salt found in bobs key agreement envelope and bob and alices ids
    mallory_key = mc.HKDF(
            algorithm=mc.hashes.SHA256(),
            length=32,
            salt=mc.b64d(agreement.get("salt")),
            info=mc.encode_fields("HKDF", alice.client_id, bob.client_id)
            ).derive(shared)

    # get the shared secret that alice derived
    alice_key = mc.b64d(alice.state["keys"][bob.client_id])

    # if alices stored secret matches the one generated from mallorys public key then the attack worked
    if mallory_key == alice_key:
        print("Attack Successful: mallory established a shared key with alice under bobs id")
    else:
        print("Attack Failed")

if __name__ == "__main__":
    main()
