# Day 12: Neurons and weights

> **Machine learning from zero, day 5 of 7** · **Time:** about 1 hour · **You will:** compute an artificial neuron with a pencil, run a tiny two-layer network, and flip a decision by changing one number in the weights.
> **Lab:** `ml_basics.neuron`, `sigmoid`, `relu`, `tiny_network`; `demo.py day12` · **Colab:** [`notebooks/day12-neurons-and-weights.ipynb`](notebooks/day12-neurons-and-weights.ipynb) · **Index:** [README](README.md)

## Learn

An **artificial neuron** does three things:

1. Multiply each input by its **weight** and add them up (a **weighted sum**).
2. Add the **bias** (a constant that shifts the result).
3. Pass the total `z` through an **activation function**:
   - **sigmoid**(z) = 1 / (1 + e^−z) squashes any number into 0..1, so it can be read as a probability. sigmoid(0) = 0.5.
   - **ReLU**(z) = max(0, z) keeps positive values and turns negatives into 0. Hidden layers usually use it.

That is the whole neuron. Day 10's logistic regression is exactly one sigmoid neuron with a weight per token.

A **neural network** wires neurons in **layers**: inputs → a **hidden layer** of neurons → an **output** neuron. Computing the output from the inputs, layer by layer, is the **forward pass**. "Deep learning" means many layers; a large language model is the same idea with billions of weights ([01b, neural networks in ten minutes](../01b-inside-the-llm-transformers-inference-and-training.md#22-neural-networks-in-ten-minutes)).

**The weights are the model.** Training (day 13) only finds good weights. After that, the code that runs the model is generic; everything the model "knows" sits in the numbers. DBA analogy: the database engine binary is the same everywhere; what makes your database *yours* is the datafiles. Change a block in a datafile and the same `SELECT` returns a different answer.

## Practical

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day12
```

Real output:

```text
Day 12a: one neuron by hand
---------------------------
inputs x = [2, 1, 0]   (links, has_free, known_sender)
weights w = [0.8, 1.5, -2.0], bias b = -1.0
z = 2*0.8 + 1*1.5 + 0*(-2.0) + (-1.0) = 2.10
sigmoid(z) = 1 / (1 + e^-z) = 0.8909  ->  SPAM
change ONE weight (links 0.8 -> -0.8): z = -1.10, sigmoid = 0.2497  ->  ham

Day 12b: a tiny 2-layer network
-------------------------------
hidden neuron 1 = relu(2*1.0 + 1*1.0 + 0*(-1.0) - 0.5) = 2.50
hidden neuron 2 = relu(2*0.5 + 1*(-1.0) + 0*2.0 + 0.0) = 0.00
output = sigmoid(2.50*2.0 + 0.00*(-1.5) - 1.0) = 0.9820  ->  SPAM
tamper one output weight (2.0 -> -2.0): output = 0.0025  ->  ham
Same code, same input, one number changed in the weights file.
```

What you are looking at:

- **12a, by hand:** inputs (2 links, says "free", unknown sender) times weights (0.8, 1.5, −2.0) plus bias −1.0 gives z = 2.10; sigmoid(2.10) = 0.8909, so spam. Change the links weight from 0.8 to −0.8 and z becomes −1.10: sigmoid gives 0.2497, so ham. **Same input, same code, one number different.**
- **12b:** hidden neuron 1 fires (2.50), hidden neuron 2 is switched off by ReLU (0.00). The output neuron combines them into 0.9820, spam. Changing one output weight from 2.0 to −2.0 turns it into 0.0025, ham.

## Security connection

**An unauthorized weight change alters behaviour, and nothing else has to change.** The serving code, the API and the tests of the code all stay the same; only the weights file differs. So:

- **Integrity of model files** is as important as integrity of code: store a hash or signature of each approved model, verify it at load time, keep models in a registry with write access for the release pipeline only, and log every change. See [model threats: supply chain](../../02-llm-security/model-threats/README.md#26-supply-chain-llm042026) and the hands-on [trojanized neural network lab](../../caisp-course/ch6-supply-chain-attacks-in-ai/labs/trojanized-neural-network/), where a small network's weights carry a hidden backdoor that normal accuracy tests do not reveal.
- **Small changes are enough.** A large model has billions of weights; an attacker who edits a handful can plant a behaviour that only appears for a specific trigger input, and normal tests still pass. "We scanned the file for malware" does not prove the weights are honest: a malware scanner looks for code, and edited weights are just different numbers.
- **The weights are also the asset to steal.** A copied weights file is a copied model ([model threats](../../02-llm-security/model-threats/README.md#23-model-extraction-and-theft-llm062026) covers theft and extraction). Encrypt at rest, restrict read access, and watch for bulk downloads.
- **Prefer safe formats.** Weights stored as `safetensors` are just numbers; pickle-based formats can run code when loaded (day 14 links to that lab).

## Try it yourself

1. Same neuron (weights 0.8, 1.5, −2.0; bias −1.0), input `[0, 1, 1]`: no links, says "free", **known** sender. Compute z and the output. Spam or ham?

   <details><summary>Answer</summary>

   z = 0 × 0.8 + 1 × 1.5 + 1 × (−2.0) − 1.0 = −1.5. sigmoid(−1.5) = 1 / (1 + e^1.5) = 0.1824, so ham. Check: `ml.neuron([0, 1, 1], [0.8, 1.5, -2.0], -1.0)`.
   </details>

2. For input `[2, 1, 0]`, what is the smallest change to the links weight (0.8) that flips the decision to ham? And to the bias alone?

   <details><summary>Answer</summary>

   The decision flips when z < 0. z = 2w + 1.5 − 1.0, so 2w + 0.5 < 0 and w < −0.25: lowering the weight from 0.8 to just below −0.25 is enough (a change of about 1.05). With the bias alone: 1.6 + 1.5 + b < 0, so b < −3.1. In a real network with millions of weights each change can be far smaller, spread over many weights.
   </details>

3. Explain to a colleague, in two sentences, why a hash check on the model file is a security control and not just a deployment detail.

   <details><summary>Answer</summary>

   The model's behaviour lives entirely in the weights, so anyone who can change the file can change every decision it makes, and no code review or code test will notice. Verifying the hash (or signature) of the approved weights at load time turns "someone edited the model" from an invisible change into a failed deployment.
   </details>

## Interview question

<details><summary><b>Q. How would you protect model weights in production?</b></summary>

Treat them as both critical code and sensitive data. Integrity: sign or hash every approved model artifact in the training pipeline, store it in a model registry where only the release pipeline can write, verify the signature at load time and refuse to serve on mismatch, keep versions immutable so you can roll back, and prefer safe formats such as safetensors over pickle. Confidentiality: encrypt at rest, restrict read access to the serving identity, log and alert on downloads, and keep weights out of containers that leave your control. Behaviour: run a fixed regression and canary test set on every new model version, because a tampered model can pass a malware scan and still be malicious.
</details>

## Next

[Day 13: learning from mistakes](day13-learning-from-mistakes.md)
