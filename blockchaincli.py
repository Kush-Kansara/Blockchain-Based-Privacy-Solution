import hashlib
import json
import datetime
import os
import random
import math
from functools import reduce
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from colorama import Fore, init
from blockchain import Blockchain, Transaction, mixer

# this just makes the colored text work properly in terminal
init(autoreset=True)

# create blockchain object
blockchain = Blockchain()

# === WALLET STUFF ===
wallets = {
    "Alice": RSA.generate(2048),
    "Bob": RSA.generate(2048),
    "Zohaib": RSA.generate(2048),
    "Charlie": RSA.generate(2048)
}

current_user = None  # who's logged in
current_key = None  # their private key
key_ring = list(wallets.values())  # all pub keys
blockchain.initialize_balances(wallets.keys())  # give everyone tokens to start

# generate a separate key for miner
miner_key = RSA.generate(2048)
miner_pubkey = miner_key.publickey().export_key()
miner_address = hashlib.sha1(miner_pubkey).hexdigest()[:10]  # short pseudonym

def login():
    # this let user pick a wallet to log in
    global current_user, current_key  # we change global vars here
    print(Fore.LIGHTYELLOW_EX + "\nAvailable Wallets:")
    for i, name in enumerate(wallets.keys()):
        print(f"  {i + 1}. {name}")  # show wallet names with number

    choice = input(Fore.YELLOW + "\nChoose a wallet to login as: ")
    try:
        selected = list(wallets.keys())[int(choice) - 1]  # get wallet based on number user gave
        current_user = selected  # set the name
        current_key = wallets[selected]  # set the private key
        print(Fore.GREEN + f"\nLogged in as: {current_user}")
    except:
        print(Fore.RED + "Invalid choice. Try again.")
        login()  # if wrong input, try again


def check_balance():
    # show token balance for current user
    if not current_user:
        print(Fore.RED + "You must log in to check your balance.")
        return
    balance = blockchain.get_balance(current_user)
    print(Fore.CYAN + f"\n{current_user}'s Balance: {balance} tokens")

def create_transaction():
    # ask user who to send to and how much
    if not current_user:
        print(Fore.RED + "You must log in before creating a transaction.")
        return None

    receiver = input(Fore.YELLOW + "Enter receiver name: ")
    amount = float(input(Fore.YELLOW + "Enter amount to send: "))

    sender_index = list(wallets.keys()).index(current_user)
    transaction = Transaction(current_user, receiver, amount, key_ring, sender_index)
    print(Fore.GREEN + "\n[\u2713] Transaction created!")
    print(Fore.CYAN + str(transaction.to_dict()))
    return transaction

def test_ring_signature():
    # this just test how ring signature works with the wallet
    print(Fore.MAGENTA + "\n--- Ring Signature Demonstration ---")
    print(Fore.LIGHTMAGENTA_EX + "Ring signatures allow a user to sign a message on behalf of a group (ring)\nwithout revealing which member signed it.\n")

    msg = input(Fore.YELLOW + "Enter a message to sign: ")  # user types some message
    from blockchain import RingSignature  # import RingSignature class
    ring = RingSignature(key_ring)  # make new ring signer with all keys
    print(Fore.CYAN + "\nMessage to sign:", msg)

    msg_hash = hashlib.sha256(msg.encode()).hexdigest()  # hash the message
    print(Fore.CYAN + "Message Hash (SHA-256):", msg_hash)

    print(Fore.LIGHTBLUE_EX + f"\nSigner: {current_user}")  # show who is signing
    print(Fore.LIGHTBLUE_EX + "Ring Members (Public Key Fingerprints):")
    for i, key in enumerate(key_ring):
        pub_fingerprint = hashlib.sha1(key.publickey().export_key()).hexdigest()[:10]  # make short fingerprint
        tag = Fore.GREEN + f"<-- {current_user} (Signer)" if current_key == key else ""  # mark the real signer
        print(f"  Member {i + 1}: {pub_fingerprint} {tag}")

    sender_index = key_ring.index(current_key)  # find index of current user in key ring
    print(Fore.YELLOW + "\nSigning the message...")
    sig = ring.sign(msg, sender_index)  # sign it
    print(Fore.GREEN + "Signature generated.")
    print(Fore.CYAN + "Signature (partial view):", sig[:3], "...")  # just show first 3 numbers

    print(Fore.YELLOW + "\nVerifying the ring signature...")
    valid = ring.verify(msg, sig)  # verify the sig
    print(Fore.GREEN + "Signature valid!" if valid else Fore.RED + "Signature invalid!")

def test_mixer():
    # test how mixer hide who send money by bouncing between addresses
    print(Fore.MAGENTA + "\n--- Mixer Demonstration ---")
    print(Fore.LIGHTMAGENTA_EX + "Mixers anonymize transactions by routing them through multiple intermediary 'mixer' addresses.\n")

    tx = create_transaction()  # first make a transaction
    if not tx:
        return  # if failed just stop

    print(Fore.YELLOW + "\nStarting Mixer Process (5 levels)...")

    mixer_addresses = ["Mixer1", "Mixer2", "Mixer3", "Mixer4", "Mixer5"]  # these are fake middle addresses
    used_path = []  # save the path for later printing
    sender = tx.sender  # start from original sender

    previous_mixer = None  # to avoid duplicate next to each other
    for i in range(5):  # do it 5 times now
        mixer_address = random.choice(mixer_addresses)
        while mixer_address == previous_mixer:
            mixer_address = random.choice(mixer_addresses)  # make sure not same as before
        previous_mixer = mixer_address
        used_path.append(mixer_address)
        sender_index = list(wallets.keys()).index(current_user)  # get index of sender
        blockchain.add_transaction(sender, mixer_address, tx.amount, key_ring, sender_index)  # add tx to blockchain
        print(Fore.LIGHTCYAN_EX + f"  [Level {i + 1}] {sender} -> {mixer_address}")
        sender = mixer_address  # now this becomes sender

    print(Fore.LIGHTCYAN_EX + f"  [Final Step] {sender} -> {tx.receiver}")
    sender_index = list(wallets.keys()).index(current_user)
    blockchain.add_transaction(sender, tx.receiver, tx.amount, key_ring, sender_index)  # final tx to receiver

    print(Fore.GREEN + "\nMixer complete. Transactions have been anonymized via:")
    print(Fore.CYAN + "   Path:", " -> ".join([tx.sender] + used_path + [tx.receiver]))  # show full path

def mine_block():
    # mine the next block (pseudonymous miner)
    print(Fore.YELLOW + f"\nPseudonymous miner [{miner_address}] is mining the block...")
    blockchain.mine_pending_transactions(miner_address)

def show_blockchain():
    # print out all blocks
    print(Fore.MAGENTA + "\n--- Blockchain State ---")
    for i, block in enumerate(blockchain.chain):
        print(Fore.BLUE + f"\nBlock {i}")
        print(Fore.CYAN + f"  Timestamp: {block.timestamp}")
        print(Fore.CYAN + f"  Previous Hash: {block.prev_hash}")
        print(Fore.CYAN + f"  Hash: {block.hash}")
        print(Fore.CYAN + f"  Nonce: {block.nonce}")
        print(Fore.LIGHTYELLOW_EX + f"  Transactions:")
        for tx in block.transactions:
            print(Fore.LIGHTWHITE_EX + f"    - From: {tx.sender} | To: {tx.receiver} | Amount: {tx.amount}")
            print(Fore.LIGHTBLACK_EX + f"      Hash: {tx.hash[:10]}..., Signed: {'Yes' if tx.signature else 'No'}")

def menu():
    # main menu loop
    while True:
        print(Fore.LIGHTBLUE_EX + f"\n(Current Wallet: {current_user if current_user else 'Not Logged In'})")
        print(Fore.LIGHTBLUE_EX + f"(Active Miner ID: {miner_address})")
        print(Fore.LIGHTGREEN_EX + """
            ========== Blockchain CLI ==========
            0. Login as User
            1. Create and Add Transaction
            2. Test Ring Signature
            3. Test Mixer (Anonymize)
            4. Mine Pending Transactions
            5. View Blockchain
            6. Check Balance
            7. Exit
        """)
        choice = input(Fore.YELLOW + "Choose an option: ")

        if choice == "0":
            login()
        elif choice == "1":
            tx = create_transaction()
            if tx:
                sender_index = list(wallets.keys()).index(current_user)
                blockchain.add_transaction(tx.sender, tx.receiver, tx.amount, key_ring, sender_index)
        elif choice == "2":
            test_ring_signature()
        elif choice == "3":
            test_mixer()
        elif choice == "4":
            mine_block()
        elif choice == "5":
            show_blockchain()
        elif choice == "6":
            check_balance()
        elif choice == "7":
            print(Fore.CYAN + "Goodbye!")
            break
        else:
            print(Fore.RED + "Invalid choice. Try again.")

if __name__ == "__main__":
    menu()
