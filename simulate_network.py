import os
import subprocess
import time

import requests

BASE_URL = "http://127.0.0.1"
NODES = [5000, 5001, 5002]
processes = []


def start_nodes():
    for port in NODES:
        chain_file = f"blockchain_{port}.json"
        if os.path.exists(chain_file):
            os.remove(chain_file)
        env = os.environ.copy()
        env["NODE_ID"] = str(port)
        process = subprocess.Popen(
            [
                os.path.join("venv", "Scripts", "python.exe"),
                "-m",
                "uvicorn",
                "bc:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        processes.append(process)
    time.sleep(4)


def stop_nodes():
    for process in processes:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()


def post(url, payload, timeout=5):
    return requests.post(url, json=payload, timeout=timeout)


def get(url, timeout=5):
    return requests.get(url, timeout=timeout)


def register_network():
    for port in NODES:
        for other in NODES:
            if port != other:
                post(f"{BASE_URL}:{port}/nodes/register", {"node": f"{BASE_URL}:{other}"})


def create_participant(port, participant_id, name, role="institution"):
    response = post(
        f"{BASE_URL}:{port}/participants/create",
        {"participant_id": participant_id, "name": name, "role": role},
    )
    response.raise_for_status()
    return response.json()


def issue_certificate(port, participant, student_id, student_name, degree, year):
    unsigned = {
        "student_name": student_name,
        "student_id": student_id,
        "degree": degree,
        "year": year,
        "institution_id": participant["participant_id"],
        "sender_id": participant["participant_id"],
        "sender_public_key": participant["public_key"],
        "issued_at": float(time.time()),
        "metadata": {"demo": True},
    }
    sign_response = post(
        f"{BASE_URL}:{port}/transactions/sign",
        {"transaction": unsigned, "private_key": participant["private_key"]},
    )
    sign_response.raise_for_status()
    signed = sign_response.json()
    transaction = signed["transaction"]
    transaction["signature"] = signed["signature"]
    add_response = post(f"{BASE_URL}:{port}/transactions/certificate", transaction)
    add_response.raise_for_status()
    return add_response.json()


def main():
    start_nodes()
    try:
        register_network()
        abc = create_participant(5000, "abc-university", "ABC University")
        xyz = create_participant(5001, "xyz-university", "XYZ University")

        print("Issuing signed certificates...")
        print(issue_certificate(5000, abc, "STU101", "Varshini", "B.Tech Computer Science", "2025")["message"])
        print(issue_certificate(5001, xyz, "STU102", "Ravi", "B.Sc Mathematics", "2025")["message"])

        print("Mining block on node 5000...")
        mine_result = post(f"{BASE_URL}:5000/mine", {"miner_id": "miner-5000"})
        print(mine_result.json()["message"])

        print("Testing invalid block rejection...")
        invalid = post(f"{BASE_URL}:5002/simulate/invalid-block", {})
        print(invalid.json()["message"])

        print("Running longest-chain consensus on node 5002...")
        consensus = post(f"{BASE_URL}:5002/consensus/resolve", {})
        print(consensus.json()["message"])

        print("Running 51% attack concept on node 5001...")
        attack = post(
            f"{BASE_URL}:5001/simulate/attack51",
            {"sender_id": xyz["participant_id"], "private_key": xyz["private_key"], "block_count": 2},
            timeout=30,
        )
        print(attack.json()["message"])

        print("Metrics from node 5001:")
        metrics = get(f"{BASE_URL}:5001/metrics").json()
        print({
            "average_block_creation_time": metrics["average_block_creation_time"],
            "average_network_delay_ms": metrics["average_network_delay_ms"],
            "average_throughput": metrics["average_throughput"],
            "node_count": metrics["node_count"],
        })
    finally:
        stop_nodes()


if __name__ == "__main__":
    main()
