import random
import sys
import numpy as np
from math import gcd

# ==========================================
# Part 1: Simplified Paillier Cryptosystem
# ==========================================

def lcm(a, b):
    return abs(a * b) // gcd(a, b)

def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception('Modular inverse does not exist')
    else:
        return x % m

def egcd(a, b):
    if a == 0:
        return (b, 0, 1)
    else:
        g, y, x = egcd(b % a, a)
        return (g, x - (b // a) * y, y)

class SimplePaillier:
    """
    A textbook implementation of Paillier for educational purposes.
    Warning: Uses small primes by default for speed. Do not use for real security.
    """
    def __init__(self, key_size=512):
        p = 499
        q = 503
        self.n = p * q
        self.n_sq = self.n * self.n
        self.g = self.n + 1
        self.lam = lcm(p - 1, q - 1)
        self.mu = modinv(self.lam, self.n)

    def get_public_key(self):
        return (self.n, self.g)

    def encrypt(self, m):
        """ Computes E(m) = g^m * r^n mod n^2 """
        r = random.randint(1, self.n - 1)
        while gcd(r, self.n) != 1:
             r = random.randint(1, self.n - 1)
        
        gm = pow(self.g, m, self.n_sq)
        rn = pow(r, self.n, self.n_sq)
        return (gm * rn) % self.n_sq

    def decrypt(self, c):
        """ Computes L(c^lambda mod n^2) * mu mod n """
        u = pow(c, self.lam, self.n_sq)
        L = (u - 1) // self.n
        return (L * self.mu) % self.n

    def homomorphic_add(self, c1, c2):
        """ E(m1) * E(m2) = E(m1 + m2) """
        return (c1 * c2) % self.n_sq

    def homomorphic_scalar_mul(self, c, k):
        """ c^k = E(m)^k = E(k * m) """
        if k < 0:
            c = modinv(c, self.n_sq)
            k = -k
        return pow(c, k, self.n_sq)

# ==========================================
# Part 2: Protocol Participants
# ==========================================

class Server:
    def __init__(self, dataset):
        self.dataset = dataset
        coeffs = np.poly(self.dataset)
        self.coeffs = [int(round(c)) for c in coeffs][::-1]
        print(f"[Server] Dataset: {self.dataset}")
        print(f"[Server] Polynomial Coeffs (a0 to an): {self.coeffs}")

    def compute_response(self, pub_key, encrypted_powers):
        """
        Receives {E(c^1), ..., E(c^n)}
        Computes R = E( P(c) * r_blind )
        """
        n, g = pub_key
        n_sq = n * n
        
        final_sum = pow(g, self.coeffs[0], n_sq)
        
        for i, enc_c_pow_i in enumerate(encrypted_powers):
            coeff_index = i + 1
            if coeff_index < len(self.coeffs):
                a_i = self.coeffs[coeff_index]
                
                term = SimplePaillier().homomorphic_scalar_mul(enc_c_pow_i, a_i)
                
                final_sum = SimplePaillier().homomorphic_add(final_sum, term)
        
        r_blind = random.randint(1, n - 1)
        response = SimplePaillier().homomorphic_scalar_mul(final_sum, r_blind)
        
        print(f"[Server] Blinding factor applied: {r_blind}")
        return response

class Client:
    def __init__(self):
        self.crypto = SimplePaillier()
        self.pk = self.crypto.get_public_key()
        
    def prepare_query(self, query_val, max_degree):
        print(f"[Client] Querying value: {query_val}")
        encrypted_powers = []
        for i in range(1, max_degree + 1):
            val = pow(query_val, i)
            enc = self.crypto.encrypt(val)
            encrypted_powers.append(enc)
        return self.pk, encrypted_powers

    def check_response(self, response_ciphertext):
        decrypted_val = self.crypto.decrypt(response_ciphertext)
        print(f"[Client] Decrypted result from Server: {decrypted_val}")
        
        if decrypted_val == 0:
            print(">>> CONCLUSION: The value IS in the set.")
        else:
            print(">>> CONCLUSION: The value is NOT in the set.")

# ==========================================
# Part 3: Execution
# ==========================================

if __name__ == "__main__":
    dataset = [10, 20, 30] # The server's secret set
    server = Server(dataset)
    client = Client()

    print("\n--- Test 1: Query for 20 (Present in Set) ---")
    query_c = 20

    pk, enc_powers = client.prepare_query(query_c, len(dataset))
    
    response_R = server.compute_response(pk, enc_powers)
    
    client.check_response(response_R)

    print("\n--- Test 2: Query for 25 (Not in Set) ---")
    query_c = 25

    pk, enc_powers = client.prepare_query(query_c, len(dataset))
    response_R = server.compute_response(pk, enc_powers)
    client.check_response(response_R)