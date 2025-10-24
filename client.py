#!/usr/bin/env python3
"""
Simple client:
- Generates RSA keypair on first run (files: <username>_priv.pem, <username>_pub.pem)
- Register / login with server
- Send encrypted messages to other users (RSA OAEP)
- Console UI with simple commands:
    /send <username> <message>
    /list
    /getkey <username>
    /exit
Note: RSA encrypts small messages only. For longer messages, implement hybrid RSA+AES.
"""
import socket
import json
import os
import base64
import threading
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 5000

def gen_keys_if_needed(username):
    """Generate RSA keys if they don't exist"""
    privfile = f'{username}_priv.pem'
    pubfile = f'{username}_pub.pem'
    
    if os.path.exists(privfile) and os.path.exists(pubfile):
        with open(privfile, 'rb') as f:
            priv = f.read()
        with open(pubfile, 'rb') as f:
            pub = f.read()
        return priv, pub
    
    # Generate new keys
    key = RSA.generate(2048)
    priv = key.export_key()
    pub = key.publickey().export_key()
    
    with open(privfile, 'wb') as f:
        f.write(priv)
    with open(pubfile, 'wb') as f:
        f.write(pub)
    
    print("Generated RSA keypair")
    return priv, pub

def recv_messages(sock, rsa_dec):
    """Background thread to receive messages"""
    try:
        while True:
            data = sock.recv(4096).decode()
            if not data:
                break
            
            msg = json.loads(data)
            
            if msg.get('cmd') == 'deliver':
                sender = msg.get('from')
                ct_b64 = msg.get('ciphertext_b64')
                
                try:
                    ct = base64.b64decode(ct_b64)
                    plaintext = rsa_dec.decrypt(ct).decode()
                    print(f"\n[{sender}]: {plaintext}\n> ", end='', flush=True)
                except Exception as e:
                    print(f"\n[{sender}]: [Unable to decrypt message]\n> ", end='', flush=True)
    except:
        pass

def main():
    print("=== Secure Chat Client ===\n")
    
    username = input("Username: ").strip()
    password = input("Password: ").strip()
    
    # Generate or load keys
    priv_pem, pub_pem = gen_keys_if_needed(username)
    
    # Connect to server
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((SERVER_HOST, SERVER_PORT))
        print("Connected to server\n")
    except Exception as e:
        print(f"Connection failed: {e}")
        return
    
    # Try to login
    login_msg = {
        'cmd': 'login',
        'username': username,
        'password': password,
        'public_key_pem': pub_pem.decode()
    }
    sock.send(json.dumps(login_msg).encode())
    response = json.loads(sock.recv(4096).decode())
    
    # If user doesn't exist, register
    if response.get('status') == 'error' and response.get('reason') == 'no user':
        print("User not found. Registering...\n")
        reg_msg = {
            'cmd': 'register',
            'username': username,
            'password': password
        }
        sock.send(json.dumps(reg_msg).encode())
        reg_response = json.loads(sock.recv(4096).decode())
        
        if reg_response.get('status') != 'ok':
            print("Registration failed")
            sock.close()
            return
        
        print("Registered successfully. Logging in...\n")
        sock.send(json.dumps(login_msg).encode())
        response = json.loads(sock.recv(4096).decode())
    
    if response.get('status') != 'ok':
        print(f"Login failed: {response.get('reason')}")
        sock.close()
        return
    
    print("Logged in successfully!\n")
    
    # Setup decryption
    priv_key = RSA.import_key(priv_pem)
    rsa_dec = PKCS1_OAEP.new(priv_key)
    
    # Start background thread to receive messages
    threading.Thread(target=recv_messages, args=(sock, rsa_dec), daemon=True).start()
    
    print("Commands:")
    print("  /send <username> <message>")
    print("  /list")
    print("  /exit\n")
    
    # Main loop
    try:
        while True:
            cmd = input("> ").strip()
            
            if not cmd:
                continue
            
            if cmd == '/exit':
                break
            
            # SEND MESSAGE
            elif cmd.startswith('/send '):
                parts = cmd.split(' ', 2)
                if len(parts) < 3:
                    print("Usage: /send <username> <message>")
                    continue
                
                to_user = parts[1]
                message = parts[2]
                
                # Get recipient's public key
                get_key_msg = {'cmd': 'get_pubkey', 'username': to_user}
                sock.send(json.dumps(get_key_msg).encode())
                key_response = json.loads(sock.recv(4096).decode())
                
                if key_response.get('status') != 'ok':
                    print(f"Error: User '{to_user}' not found or hasn't logged in yet")
                    continue
                
                # Encrypt message with recipient's public key
                recipient_pub_key = RSA.import_key(key_response['public_key'].encode())
                rsa_enc = PKCS1_OAEP.new(recipient_pub_key)
                
                try:
                    ciphertext = rsa_enc.encrypt(message.encode())
                    ct_b64 = base64.b64encode(ciphertext).decode()
                    
                    # Send encrypted message
                    send_msg = {
                        'cmd': 'send',
                        'from': username,
                        'to': to_user,
                        'ciphertext_b64': ct_b64
                    }
                    sock.send(json.dumps(send_msg).encode())
                    send_response = json.loads(sock.recv(4096).decode())
                    
                    if send_response.get('status') == 'ok':
                        print("Message sent!")
                    else:
                        print("Failed to send message")
                except Exception as e:
                    print(f"Error: Message too long (max 190 bytes)")
            
            # LIST USERS
            elif cmd == '/list':
                list_msg = {'cmd': 'list_users'}
                sock.send(json.dumps(list_msg).encode())
                list_response = json.loads(sock.recv(4096).decode())
                
                if list_response.get('status') == 'ok':
                    users = list_response.get('users', {})
                    print("\nUsers:")
                    for user, pub_key in users.items():
                        status = "online" if pub_key else "offline"
                        print(f"  - {user} ({status})")
                    print()
            
            else:
                print("Unknown command. Use /send, /list, or /exit")
    
    except KeyboardInterrupt:
        print("\nExiting...")
    finally:
        sock.close()

if __name__ == '__main__':
    main()

