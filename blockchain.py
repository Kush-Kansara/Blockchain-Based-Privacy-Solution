import hashlib
import json
import datetime
import random
from functools import reduce
from Crypto.PublicKey import RSA

class Block:
    def __init__(self, transactions, timestamp, prev_hash):
        self.transactions = transactions  # list of transactions in this block
        self.timestamp = timestamp  # when the block was created
        self.prev_hash = prev_hash  # hash of the previous block in the chain
        self.nonce = 0  # used for mining (proof of work)
        self.hash = self.calculate_hash()  # current block's hash

    def calculate_hash(self):
        # convert all transactions to JSON so it's easy to hash
        transactions_json = json.dumps([tx.to_dict() for tx in self.transactions], sort_keys=True)

        # make a string of all block info (tx, time, prev hash, nonce)
        block_content = transactions_json + self.timestamp + self.prev_hash + str(self.nonce)

        # return the SHA-256 hash of the block content
        return hashlib.sha256(block_content.encode()).hexdigest()

    def mine_block(self, difficulty=2):
        # keep changing the nonce until the hash starts with the required number of zeroes
        while self.hash[:difficulty] != "0" * difficulty:
            self.nonce += 1
            self.hash = self.calculate_hash()
        print("Block mined successfully with hash:", self.hash)

class Blockchain:
    def __init__(self):
        self.chain = []  # the actual blockchain, list of blocks
        self.pending_transactions = []  # transactions waiting to be added to block
        self.miner_rewards = 10  # fixed reward for miners
        self.block_size = 2  # max txs per block
        self.balances = {}  # balance of every user
        self.create_genesis_block()  # make the first block

    def initialize_balances(self, users, initial_amount=1000):
        # give each user some starting tokens
        for user in users:
            self.balances[user] = initial_amount
        print("\nBalances initialized:")
        for user, bal in self.balances.items():
            print(f"   - {user}: {bal} tokens")

    def create_genesis_block(self):
        # first block is empty and hardcoded
        genesis_block = Block([], "01/03/2025", "0")
        self.chain.append(genesis_block)

    def get_last_block(self):
        # get the most recent block
        return self.chain[-1]

    def get_balance(self, user):
        # get user's balance or 0 if not there
        return self.balances.get(user, 0)

    def update_balances(self, transaction):
        sender = transaction.sender
        receiver = transaction.receiver
        amount = transaction.amount

        # only reduce sender if it's not the network (like reward tx)
        if sender != "Network":
            self.balances[sender] -= amount

        # increase receiver balance
        self.balances[receiver] = self.balances.get(receiver, 0) + amount

    def add_transaction(self, sender, receiver, amount, key_ring, sender_index):
        # check if sender got enough balance
        if sender != "Network" and self.get_balance(sender) < amount:
            print(f"\nTransaction Failed: {sender} has insufficient balance ({self.get_balance(sender)} tokens).")
            return False

        # make the tx and sign it with ring sig
        transaction = Transaction(sender, receiver, amount, key_ring, sender_index)
        transaction.sign_transaction()

        # verify it and add to pending
        if transaction.is_valid_transaction():
            self.pending_transactions.append(transaction)
            print(f"\nTransaction Added: {transaction.to_dict()}")
            self.update_balances(transaction)
            return len(self.chain) + 1
        else:
            print("\nInvalid Transaction")
            return False

    def mine_pending_transactions(self, miner_address):
        print(f"\nPending Transactions Before Mining: {len(self.pending_transactions)}")

        # nothing to mine if no txs
        if len(self.pending_transactions) < 1:
           print("Not enough transactions to mine.")
           return False

        # reward tx added first so it gets mined too
        reward_tx = Transaction("Network", miner_address, self.miner_rewards, [], 0)
        self.pending_transactions.append(reward_tx)
        self.update_balances(reward_tx)

        # create and mine the block
        new_block = Block(
            self.pending_transactions[:self.block_size],
            datetime.datetime.now().strftime("%m/%d/%Y, %H:%M:%S"),
            self.get_last_block().hash
        )
        new_block.mine_block()
        self.chain.append(new_block)

        # remove mined txs from pending
        self.pending_transactions = self.pending_transactions[self.block_size:]

        print(f"Block successfully mined! Miner {miner_address} rewarded {self.miner_rewards} tokens.")
        return True

class Transaction:
    def __init__(self, sender, receiver, amount, key_ring, sender_index):
        self.sender = sender  # who sending money
        self.receiver = receiver  # who getting the money
        self.amount = amount  # how much money
        self.key_ring = key_ring  # list of pub keys for ring signature
        self.sender_index = sender_index  # which one in ring is the actual signer
        self.timestamp = datetime.datetime.now().strftime("%m/%d/%Y, %H:%M:%S")  # when tx made
        self.hash = self.calculate_hash()  # unique hash of this tx
        self.signature = None  # signature will go here

    def calculate_hash(self):
        # make a hash with sender, receiver, amount and time
        return hashlib.sha256(
            (self.sender + self.receiver + str(self.amount) + self.timestamp).encode()
        ).hexdigest()

    def sign_transaction(self):
        # use ring signature to sign tx
        ring_signer = RingSignature(self.key_ring)
        self.signature = ring_signer.sign(self.hash, self.sender_index)

    def is_valid_transaction(self):
        # if network sending money (like miner reward), it's valid no matter what
        if self.sender == "Network":
            return True
        # else verify signature using ring
        ring_signer = RingSignature(self.key_ring)
        return ring_signer.verify(self.hash, self.signature)

    def to_dict(self):
        # return tx details as dictionary so it can be printed or saved
        return {
            "sender": self.sender,
            "receiver": self.receiver,
            "amount": self.amount,
            "timestamp": self.timestamp,
            "hash": self.hash,
            "signature": self.signature
        }


class RingSignature:
    def __init__(self, key_ring, bit_length=2048):
        self.key_ring = key_ring  # list of public keys
        self.bit_length = bit_length
        self.num_members = len(key_ring)
        self.q = 1 << (bit_length - 1)  # large prime-like number for randomness

    def sign(self, message, signer_index):
        # convert message to a number
        msg_hash_num = int(hashlib.sha1(message.encode()).hexdigest(), 16)

        # s will hold the random values or signature parts
        signature_parts = [None] * self.num_members

        # generate random start value u
        random_u = random.randint(0, self.q)

        # start the loop with this value
        starting_commit = current_commit = self.E(random_u, msg_hash_num)

        # go around the ring skipping signer
        for i in (list(range(signer_index + 1, self.num_members)) + list(range(signer_index))):
            # choose random s[i]
            signature_parts[i] = random.randint(0, self.q)

            # encrypt s[i] with public key of member i
            encrypted_s = pow(signature_parts[i], self.key_ring[i].e, self.key_ring[i].n)

            # update commit with xor of current_commit and encrypted_s
            current_commit = self.E(current_commit ^ encrypted_s, msg_hash_num)

            # if it's the last one, wrap around
            if (i + 1) % self.num_members == 0:
                starting_commit = current_commit

        # calculate signer's s value (private key used here)
        signature_parts[signer_index] = pow(current_commit ^ random_u, self.key_ring[signer_index].d, self.key_ring[signer_index].n)

        # return final ring signature
        return [starting_commit] + signature_parts

    def verify(self, message, ring_signature):
        msg_hash_num = int(hashlib.sha1(message.encode()).hexdigest(), 16)
        # raise each s to pubkey e mod n
        encrypted_s_parts = [pow(ring_signature[i + 1], self.key_ring[i].e, self.key_ring[i].n) for i in range(len(ring_signature) - 1)]

        # reduce using xor + E function starting from c
        final_commit = reduce(lambda x, i: self.E(x ^ encrypted_s_parts[i], msg_hash_num), range(self.num_members), ring_signature[0])

        # if the final commit matches the original, it's valid
        return final_commit == ring_signature[0]

    def E(self, x, p):
        # this function just hashes x and p together
        return int(hashlib.sha1(f"{x}{p}".encode()).hexdigest(), 16)


# Mixer Function
def mixer(transaction, level, blockchain):
    mixer_addresses = ["Mixer1", "Mixer2", "Mixer3", "Mixer4", "Mixer5"]  # fake middle nodes
    sender = transaction.sender  # original sender
    receiver = transaction.receiver  # original receiver
    amount = transaction.amount  # how much to send

    previous_mixer = None  # to make sure same address not used twice in a row

    for i in range(level):  # number of hops to do before sending to final person
        mixer_address = random.choice(mixer_addresses)
        while mixer_address == previous_mixer:
            mixer_address = random.choice(mixer_addresses)  # make sure it's different than last one

        previous_mixer = mixer_address

        # send from sender to this mixer
        blockchain.add_transaction(sender, mixer_address, amount, transaction.key_ring, transaction.sender_index)

        # next sender becomes the mixer just used
        sender = mixer_address

    # finally send to the real receiver
    blockchain.add_transaction(sender, receiver, amount, transaction.key_ring, transaction.sender_index)
