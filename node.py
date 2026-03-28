

import hashlib
import json
import time
import sys
from uuid import uuid4
from flask import Flask, jsonify, request
import requests
import os

# -----------------------------
# Blockchain Class
# -----------------------------
class Blockchain:
    def __init__(self, node_id):
        self.chain = []
        self.pending_certificates = []
        self.nodes = set()
        self.node_id = node_id

        # Load existing blockchain if exists
        if os.path.exists(f'blockchain_{node_id}.json'):
            with open(f'blockchain_{node_id}.json', 'r') as file:
                self.chain = json.load(file)
        else:
            self.create_block(previous_hash='0')

    def create_block(self, previous_hash):
        block = {
            'index': len(self.chain) + 1,
            'timestamp': time.time(),
            'certificates': self.pending_certificates,
            'previous_hash': previous_hash,
        }

        block['hash'] = self.hash(block)

        self.pending_certificates = []
        self.chain.append(block)

        self.save_chain()
        return block

    def hash(self, block):
        encoded_block = json.dumps(block, sort_keys=True).encode()
        return hashlib.sha256(encoded_block).hexdigest()

    def get_last_block(self):
        return self.chain[-1]

    def add_certificate(self, student_id, student_name, degree, university_id):
        certificate = {
            'student_id': student_id,
            'student_name': student_name,
            'degree': degree,
            'university_id': university_id,
            'timestamp': time.time()
        }
        self.pending_certificates.append(certificate)
        return certificate

    def save_chain(self):
        with open(f'blockchain_{self.node_id}.json', 'w') as file:
            json.dump(self.chain, file, indent=4)

    def add_node(self, address):
        self.nodes.add(address)

    def is_chain_valid(self, chain):
        previous_block = chain[0]
        block_index = 1

        while block_index < len(chain):
            block = chain[block_index]

            if block['previous_hash'] != previous_block['hash']:
                return False

            if self.hash(block) != block['hash']:
                return False

            previous_block = block
            block_index += 1

        return True
# -----------------------------
# Node Setup
# -----------------------------
app = Flask(__name__)

port = int(sys.argv[1])
node_id = str(port)
blockchain = Blockchain(node_id)

# -----------------------------
# Add Certificate (Transaction)
# -----------------------------
@app.route('/add_certificate', methods=['POST'])
def add_certificate():
    data = request.get_json()

    required = ['student_id', 'student_name', 'degree', 'university_id']
    if not all(k in data for k in required):
        return 'Missing fields', 400

    cert = blockchain.add_certificate(
        data['student_id'],
        data['student_name'],
        data['degree'],
        data['university_id']
    )

    return jsonify({'message': 'Certificate added', 'certificate': cert}), 201

# -----------------------------
# Mine Block
# -----------------------------
@app.route('/mine', methods=['GET'])
def mine():
    last_block = blockchain.get_last_block()
    previous_hash = last_block['hash']

    block = blockchain.create_block(previous_hash)

    # Broadcast to other nodes
    for node in blockchain.nodes:
        requests.post(f"{node}/receive_block", json=block)

    return jsonify({'message': 'Block mined and broadcasted', 'block': block})

# -----------------------------
# Receive Block
# -----------------------------
@app.route('/receive_block', methods=['POST'])
def receive_block():
    block = request.get_json()
    last_block = blockchain.get_last_block()

    if block['previous_hash'] == last_block['hash']:
        blockchain.chain.append(block)
        blockchain.save_chain()
        return jsonify({'message': 'Block added'}), 200
    else:
        return jsonify({'message': 'Invalid block'}), 400

# -----------------------------
# View Chain
# -----------------------------
@app.route('/chain', methods=['GET'])
def view_chain():
    return jsonify({'chain': blockchain.chain})

# -----------------------------
# Register Nodes
# -----------------------------
@app.route('/register_node', methods=['POST'])
def register_node():
    data = request.get_json()
    blockchain.add_node(data['node'])
    return jsonify({'message': 'Node added', 'nodes': list(blockchain.nodes)})

# -----------------------------
# Run Node
# -----------------------------
if __name__ == '__main__':
    app.run(port=port)
