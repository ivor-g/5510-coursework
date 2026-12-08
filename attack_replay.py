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
    # take insecure argument in so it can be passed into messaging_client
    parser = argparse.ArgumentParser(description="Key Exchange Attack")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    # start the server and get the port
    httpd, port = start_server()

    # create client objects for alice and bob
    alice = mc.MessagingClient("localhost", port, "alice.json", "Alice", args.insecure)
    bob = mc.MessagingClient("localhost", port, "bob.json", "Bob", args.insecure)

    # connect clients to messaging server
    alice.connect()
    bob.connect()

    message = "message to be replayed"
    # send original message as mallory to bob
    alice.send_message(bob.client_id, message)

    # mallory gets bobs message from the server
    captured_envelope = None
    for envelope in ms.MAILBOXES[bob.client_id]:
        if envelope.get("message_type") == "message":
            captured_envelope = envelope

    # get bob to recieve the message and clear his inbox
    # if not in insecure mode this will register the message id with bob to prevent replay
    bob.poll_once()

    # mallory resends the envelope as alice
    alice._request("POST", "/send", captured_envelope)

    # bob receives the message
    envelopes = bob.poll_once()
    for envelope in envelopes:
        if envelope.get("text") == message:
            print("Attack Successful: mallory replayed a message to bob")
            break
        else:
            print(f"Attack Failed: {envelope.get("detail")}")
            break
            

if __name__ == "__main__":
    main()
