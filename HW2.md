## Homework 2
### Problem 1
(1) Why are PRGs essential to AI systems (e.g., for training data sampling, model initialization, etc.) and what happens if their intended functionality is compromised?

AI systems do not just "use" randomness; they are built upon it. PRGs provide the stochastic (random) foundation for nearly every stage of the machine learning pipeline.

From model initialization aspect, neural networks start with random weights. PRGs ensure these weights break symmetry, allowing different neurons to learn different features. If the PRG is compromised (e.g., it outputs a constant or predictable value), the network may fail to learn complex patterns because neurons will update identically.

From training dynamics aspect, algorithms like Stochastic Gradient Descent (SGD) rely on shuffling training data randomly. This shuffling prevents the model from memorizing the order of data. A flawed PRG could introduce repeating patterns in data selection, causing the model to overfit or fail to converge.

From generative models aspect, models like GANs (Generative Adversarial Networks) and Diffusion models use noise vectors as input to generate new images or text. The diversity of the output depends entirely on the quality of this noise.

Consequences of compromise are as follows: If an attacker compromises the PRG (e.g., by predicting the seed), they can predict the model's initial state and its training path. This predictability allows "model extraction" attacks, where an adversary steals the intellectual property of the model. In reinforcement learning, a compromised PRG can force an agent to take predictable actions, making it easy for an adversary to trap or exploit the agent.

(2) How does dependence on PRGs in AI systems create security, fairness, and privacy risks on a societal scale?

When AI systems operate at a societal scale, dependence on weak randomness creates systemic vulnerabilities.

For security risks:

- Backdoors and APTs: State actors or Advanced Persistent Threats (APTs) could engineer a PRG with a "backdoor." This weakness would allow them to predict the random values used in a target's AI defense system. For example, a cybersecurity AI might randomly sample network traffic to inspect for malware. If the attacker knows the PRG sequence, they can time their attack to occur exactly when the AI is not looking.

- Adversarial vulnerability: Many defenses against adversarial examples (optical illusions that fool AI) rely on "randomized smoothing" or adding noise to the input. If that noise is predictable, the defense collapses, leaving critical systems like autonomous vehicles vulnerable to manipulation.

For fairness risks:

- Biased sampling: AI training assumes that data batches are a random, representative sample of the world. A biased PRG might consistently under-sample minority groups during training. This technical failure translates directly into societal discrimination, as the final model will be less accurate for those under-represented populations.

- Synthetic data bias: Companies often use synthetic data to train models when real data is scarce. This data is generated using PRGs. If the generator is flawed, the synthetic population will not reflect reality, leading to models that fail in the real world.

For privacy risks:

- Differential privacy failure: Differential Privacy (DP) is the gold standard for protecting user data in AI. It works by adding a calculated amount of random noise to the data to mask individual contributions. This guarantee is mathematical and absolute, but only if the noise is truly random. If the PRG is weak, an attacker can mathematically "subtract" the noise and reveal the sensitive private data underneath, such as medical records or financial history.

(3) What safeguards and protective measures should be implemented to secure PRGs in AI systems and mitigate potential risks?

To mitigate these risks, organizations must treat PRGs as critical security infrastructure, not just a utility function.

For technical safeguards:

- Use cryptographically secure PRGs (CSPRGs): Developers should replace standard generators (like the Mersenne Twister used in Python’s default random) with CSPRGs for any security-critical or high-stakes AI application. CSPRGs are designed specifically to resist prediction even if an attacker sees a long sequence of outputs.

- Hardware entropy: Systems should seed their generators using hardware-based entropy sources (like thermal noise or quantum phenomena) rather than predictable timestamps.

- Seed management: The "seed" is the starting point of the random sequence. Organizations must protect these seeds like passwords. They should rotate seeds regularly and never hard-code them into the software.

For policy and transparency frameworks:

- Algorithmic audits: Technical standards should require audits of the source of randomness. Auditors must verify that the PRG implementation complies with standards like NIST SP 800-90 series.

- Transparency in model cards: AI documentation (often called Model Cards) should explicitly state which PRG was used and how it was seeded. This transparency allows downstream users to assess the security posture of the model.

- Fairness testing: Quality assurance teams must test models specifically for artifacts caused by poor randomness. This includes checking if the model behaves consistently across different random seeds.

### Problem 2

(1) Private Set-Membership Test Protocol Design

**1. Why the root polynomial form is inappropriate**

The root form of the polynomial is defined as:
$$P_S(x) = \prod_{i=1}^{n}(x - s_i)$$
To compute the encryption of this polynomial evaluation $E_{pk}(P_S(c))$, the server would need to compute the encryption of the product of terms: $E_{pk}((c - s_1) \cdot (c - s_2) \cdots)$.

However, the Paillier cryptosystem is additively homomorphic. It supports:
- Homomorphic Addition: $E_{pk}(m_1) \cdot E_{pk}(m_2) = E_{pk}(m_1 + m_2)$
- Scalar Multiplication: $E_{pk}(m)^k = E_{pk}(k \cdot m)$

It does not support the multiplication of two encrypted values (i.e., you cannot compute $E_{pk}(m_1 \cdot m_2)$ given only $E_{pk}(m_1)$ and $E_{pk}(m_2)$). Since the root form requires multiplying the encrypted factors $(c - s_i)$ together, the server cannot compute $E_{pk}(P_S(c))$ using this form.

**2. How the standard polynomial form allows computation**

The standard polynomial form is:
$$P_S(x) = \sum_{i=0}^{n} a_i x^i = a_n x^n + a_{n-1} x^{n-1} + \dots + a_1 x + a_0$$

This form expresses the evaluation as a linear combination of the powers of $x$. The server can compute the encrypted evaluation as follows:

- Pre-computation: Since the server possesses the set $S$, it can pre-compute the coefficients $a_0, \dots, a_n$ of the polynomial that has roots at all $s_i \in S$.
- Homomorphic Evaluation:
    * The client sends the encryptions of the powers of the query: $E_{pk}(c^1), E_{pk}(c^2), \dots, E_{pk}(c^n)$.
    * The server uses the scalar multiplication property to compute the term $E_{pk}(a_i \cdot c^i)$ by calculating $E_{pk}(c^i)^{a_i} \pmod{n^2}$.
    * The server uses the homomorphic addition property to sum all terms by multiplying the computed ciphertexts together:
        $$E_{pk}(P_S(c)) = E_{pk}(\sum_{i=0}^n a_i c^i) = \prod_{i=0}^n E_{pk}(c^i)^{a_i} \pmod{n^2}$$
        *(Note: For the $a_0$ term, the server computes $E_{pk}(a_0)$ directly or asks for $E_{pk}(1)$ from the client).*

**3. Why and how to incorporate a blinding factor $r$**

Why:
If the server simply returns the ciphertext $Z = E_{pk}(P_S(c))$, the client will decrypt it to obtain the value $y = P_S(c)$.
* If $c \in S$, $y = 0$.
* If $c \notin S$, $y$ will be some non-zero integer.
Revealing the specific non-zero value of $P_S(c)$ leaks partial information about the server's set $S$ (it reveals the value of the server's polynomial at point $c$). To satisfy the requirement of not learning anything about $S$ (other than set membership), the server must mask this value.

How:
The server selects a random non-zero integer $r$. It updates the ciphertext $Z$ using the homomorphic scalar multiplication property:
$$R = Z^r = E_{pk}(P_S(c))^r = E_{pk}(r \cdot P_S(c))$$
* If $P_S(c) = 0$, then $r \cdot P_S(c) = 0$, so $R$ decrypts to $0$.
* If $P_S(c) \neq 0$, then $r \cdot P_S(c)$ is a random value that masks the original evaluation result.

**4. Detailed Protocol Description**

Setup:
* Server: Holds dataset $S = \{s_1, \dots, s_n\}$. Computes polynomial coefficients $a_0, \dots, a_n$ such that $P_S(x) = \sum a_i x^i = \prod (x - s_i)$.
* Client: Holds private query value $c$.

Protocol Steps:

- Client Key Generation & Encryption:
    * Client generates keys: $(pk, sk) \leftarrow \text{KeyGen}()$.
    * Client computes powers of $c$: $c^1, c^2, \dots, c^n$.
    * Client encrypts each power: $C_i = E_{pk}(c^i)$ for $i = 1, \dots, n$.
    * Client sends public key $pk$ and ciphertexts $\{C_1, \dots, C_n\}$ to the Server.

- Server Computation:
    * Server computes the encrypted polynomial evaluation $Z$:
        $$Z = E_{pk}(a_0) \cdot \prod_{i=1}^{n} (C_i)^{a_i} \pmod{n^2}$$
        *(This results in $Z = E_{pk}(P_S(c))$)*.
    * Server generates a random non-zero blinding factor $r$.
    * Server computes the blinded ciphertext $R$:
        $$R = Z^r \pmod{n^2}$$
    * Server sends $R$ to the Client.

- Client Decryption & Verification:
    * Client decrypts $R$: $v = \text{Dec}(sk, R)$.
    * Result:
        * If $v = 0$, Client concludes $c \in S$.
        * If $v \neq 0$, Client concludes $c \notin S$.

(2) Informal Security Analysis

Model: Honest-but-Curious (parties follow the protocol steps but try to learn extra information from the messages received).

- Client Privacy (Protecting $c$ from Server)
    - The server receives the public key $pk$ and a list of ciphertexts $\{E_{pk}(c^1), \dots, E_{pk}(c^n)\}$.
    - The Paillier cryptosystem is semantically secure (IND-CPA). This means that a computationally bounded adversary (the server) cannot distinguish an encryption of $c$ (or its powers) from an encryption of a random number.
    - Therefore, the server learns no information about the value of $c$ from the ciphertexts.

- Server Privacy (Protecting $S$ from Client)
    - The client receives a single ciphertext $R = E_{pk}(r \cdot P_S(c))$.
    - Upon decryption, the client obtains the plaintext value $v = r \cdot P_S(c)$.
    * Case $c \in S$: $P_S(c) = 0$, so $v = 0$. The client learns that $c$ is in the set.
    * Case $c \notin S$: $P_S(c) = k$ (where $k \neq 0$). The client computes $v = r \cdot k$. Since $r$ is a random value chosen by the server and unknown to the client, the product $r \cdot k$ is uniformly distributed (conceptually similar to a One-Time Pad multiplication in this context).
    - Consequently, if the result is not zero, the client sees a "random" value. This prevents the client from learning the specific value of $P_S(c)$, ensuring that no information about the polynomial coefficients (and thus the set $S$) is leaked beyond the binary fact of membership.

（3）Github link: 

### Problem 3
(1) What are the consequences of this tradeoff for various stakeholders (developers, users, society as a whole) and how does it relate to the challenge of aligning AI with human values and goals?

The tradeoff between accuracy and bias in LLMs creates distinct, often conflicting consequences for developers, users, and society. 

For developers, this conflict manifests as the "alignment tax," where increasing a model's safety often degrades its raw performance. They must balance the reputational risk of a model generating hate speech against the commercial risk of releasing a "lobotomized" product that refuses helpful requests. 

Users experience this tradeoff directly through service friction. A researcher might find a hyper-safe model useless because it refuses to analyze historical warfare data due to "violence" filters, while a casual user might find a purely accurate model disturbing if it generates toxic content. 

On a societal level, this tension complicates the challenge of aligning AI with human values because "human values" are not monolithic. If developers prioritize safety to protect marginalized groups, they may be accused of censorship by free speech advocates. Conversely, if they prioritize raw accuracy, they risk amplifying the internet's inherent biases, potentially radicalizing users. 

This dynamic reveals that alignment is not just a technical problem of code compliance, but a complex negotiation of power. We are effectively asking who gets to decide which values the AI prioritizes—the corporate developer, the individual user, or a regulatory body—and the answer fundamentally alters the utility and safety of the technology for everyone involved.

(2) What specific goals or risks (financial, legal, reputational, or societal) may compel developers to fine-tune LLMs toward unrestricted (and supposedly more accurate) or restricted (and supposedly safer) outputs, and what are the consequences of swinging too far in either direction?

Developers are driven to fine-tune LLMs toward either restricted or unrestricted states by a complex mix of financial, legal, and reputational goals. The push toward restriction is largely defensive. Companies face immense reputational damage and potential legal liability if their product makes headlines for encouraging self-harm or spewing racial slurs. Consequently, they often over-correct, creating models that are "safe" but functionally broken. The consequence of swinging too far in this direction is a system that hallucinates safety violations in benign contexts, such as refusing to answer medical questions about anatomy or declining to write code for cybersecurity defense. 

On the other hand, the financial incentive for "unrestricted" models is driven by the demand for raw capability. Specialized industries, like defense or creative writing, require tools that do not lecture the user. However, swinging too far toward unrestricted accuracy invites catastrophic risks. A purely "accurate" model optimized only to predict the next word from internet data will faithfully reproduce dangerous knowledge, such as instructions for synthesizing bio-weapons or executing cyberattacks. This creates a dangerous paradox where the most capable models are often the most dangerous, forcing developers to navigate a narrow path where they attempt to filter out harm without destroying the model's intellectual utility.

(3) How sensitive optimal fine-tuning is to other non-objective criteria or non-quantitative factors, such as contextual settings, personal or political views, ethical standards or societal norms?

Optimal fine-tuning is extremely sensitive to non-objective criteria because concepts like "safety," "truth," and "bias" are inherently subjective and context-dependent. A model cannot easily distinguish between a harmful request and a benign one that uses similar language. For instance, a query about "killing a Linux process" uses violent terminology but is a standard technical request; a hyper-corrected model might flag this as unsafe, demonstrating how a lack of contextual awareness leads to failure. 

Furthermore, what counts as "accurate" is often politically charged. Factual data on controversial topics, such as geopolitical conflicts or gender identity, might be viewed as objective by one group and as biased propaganda by another. When developers fine-tune a model to handle these topics, they are inevitably encoding specific ethical standards or societal norms into the system, often those of the low-wage human workers used in reinforcement learning from human feedback. These workers bring their own cultural and personal biases to the labeling process. 

Therefore, fine-tuning does not remove bias; it simply shifts the model toward a specific, curated set of biases deemed acceptable by the developers. This means that a model’s "safety" is not a universal constant, but a reflection of the specific political and social views of its creators, making true neutrality effectively impossible.