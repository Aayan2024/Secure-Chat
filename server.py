#!/usr/bin/env python3
"""
Simple multi-client relay server for the semester project.
- Accepts registrations/logins (stores users in users.json)
- Stores public keys for connected devices
- Forwards encrypted messages (server never decrypts)
Protocol: newline-delimited JSON messages.
"""
import socket
import threading
import json
import os
import hashlib

HOST = '0.0.0.0'
PORT = 5000
USERS_FILE = 'users.json'

lock = threading.Lock()

# Runtime structures
clients = {}  # username -> (conn, public_key_pem)
pending_messages = {}  # username -> list of messages

def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, 'r') as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=2)

def hash_password(password, salt):
    return hashlib.sha256((password + salt).encode()).hexdigest()

def handle_client(conn, addr):
    username = None
    try:
        while True:
            data = conn.recv(4096).decode()
            if not data:
                break
            
            msg = json.loads(data)
            cmd = msg.get('cmd')
            
            # REGISTER
            if cmd == 'register':
                users = load_users()
                uname = msg['username']
                
                if uname in users:
                    conn.send(json.dumps({'status': 'error', 'reason': 'user exists'}).encode())
                    continue
                
                salt = os.urandom(8).hex()
                users[uname] = {
                    'pwd_hash': hash_password(msg['password'], salt),
                    'salt': salt,
                    'public_key': None
                }
                save_users(users)
                conn.send(json.dumps({'status': 'ok'}).encode())
            
            # LOGIN
            elif cmd == 'login':
                users = load_users()
                uname = msg['username']
                
                if uname not in users:
                    conn.send(json.dumps({'status': 'error', 'reason': 'no user'}).encode())
                    continue
                
                rec = users[uname]
                if rec['pwd_hash'] != hash_password(msg['password'], rec['salt']):
                    conn.send(json.dumps({'status': 'error', 'reason': 'bad password'}).encode())
                    continue
                
                # Save connection and public key
                pubkey_pem = msg.get('public_key_pem')
                with lock:
                    clients[uname] = (conn, pubkey_pem)
                username = uname
                
                # Save public key to file
                rec['public_key'] = pubkey_pem
                save_users(users)
                
                conn.send(json.dumps({'status': 'ok'}).encode())
                
                # Send pending messages
                with lock:
                    msgs = pending_messages.pop(username, [])
                for m in msgs:
                    try:
                        conn.send(json.dumps({'cmd': 'deliver', 'from': m['from'], 'ciphertext_b64': m['ciphertext_b64']}).encode())
                    except:
                        pass
            
            # GET PUBLIC KEY
            elif cmd == 'get_pubkey':
                users = load_users()
                other = msg['username']
                
                if other in users and users[other].get('public_key'):
                    conn.send(json.dumps({'status': 'ok', 'public_key': users[other]['public_key']}).encode())
                else:
                    conn.send(json.dumps({'status': 'error', 'reason': 'no public key'}).encode())
            
            # SEND MESSAGE
            elif cmd == 'send':
                to = msg['to']
                ct = msg['ciphertext_b64']
                sender = msg.get('from')
                
                with lock:
                    if to in clients:
                        dest_conn, _ = clients[to]
                        try:
                            dest_conn.send(json.dumps({'cmd': 'deliver', 'from': sender, 'ciphertext_b64': ct}).encode())
                        except:
                            # Store if delivery fails
                            pending_messages.setdefault(to, []).append({'from': sender, 'ciphertext_b64': ct})
                    else:
                        # User offline, store message
                        pending_messages.setdefault(to, []).append({'from': sender, 'ciphertext_b64': ct})
                
                conn.send(json.dumps({'status': 'ok'}).encode())
            
            # LIST USERS
            elif cmd == 'list_users':
                users = load_users()
                conn.send(json.dumps({'status': 'ok', 'users': {u: users[u].get('public_key') for u in users}}).encode())
    
    except Exception as e:
        print(f"Error: {e}")
    finally:
        if username:
            with lock:
                clients.pop(username, None)
        conn.close()
        print(f"Connection closed: {addr}")

def main():
    print(f"Server starting on port {PORT}")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(10)
    
    print("Server ready. Waiting for connections...")
    
    try:
        while True:
            conn, addr = s.accept()
            print(f"New connection from {addr}")
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        s.close()

if __name__ == '__main__':
    main()