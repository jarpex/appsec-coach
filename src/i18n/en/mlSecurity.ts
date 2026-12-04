import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'python-ml-torch-load-upload-01': {
    title: 'Python (PyTorch / FastAPI): Loading a user checkpoint via torch.load without weights_only=True',
    hints: [
      'What serialization format does torch.load() use by default?',
      'Without weights_only=True, PyTorch calls the standard pickle module.',
      'Loading a malicious .pt file via UploadFile gives RCE through __reduce__.',
    ],
    explanation: {
      rootCause:
        'torch.load(buffer, map_location="cpu") without the weights_only=True parameter uses the untrusted pickle deserializer for bytes uploaded by the user via the API.',
      exploitation:
        'The attacker uploads a checkpoint file with an embedded object whose __reduce__ method calls os.system or subprocess.Popen, and gets instant RCE on the validation server.',
      fixNotes:
        'Pass weights_only=True (in PyTorch >= 2.6 this is the default, but for compatibility and explicitness it is important to specify it), and for user artifacts prefer the safetensors format.',
      interviewChecklist: [
        'Explain that torch.load without weights_only=True uses pickle under the hood',
        'Show the RCE scenario via UploadFile -> __reduce__',
        'Propose weights_only=True or a switch to safetensors',
      ],
    },
  },
  'python-ml-torch-load-resume-02': {
    title: 'Python (PyTorch): Resuming fine-tuning from network storage via torch.load',
    hints: [
      'Is it safe to call torch.load for a checkpoint from shared network storage without weights_only=True?',
      'If latest.pt in shared storage is compromised or swapped, arbitrary code runs on the GPU node.',
      'Use weights_only=True and verify the checkpoint integrity/signature.',
    ],
    explanation: {
      rootCause:
        'A checkpoint from shared network storage (NFS/S3) is loaded via torch.load without weights_only=True and without verifying a cryptographic signature/hash.',
      exploitation:
        'An attacker or a compromised worker swaps latest.pt in the shared folder, leading to RCE on the GPU cluster at the next training run.',
      fixNotes:
        'Store model weights in safetensors and training metadata (epoch, lr) in JSON; if torch.load is needed, always set weights_only=True and verify the artifact SHA-256/signature.',
      interviewChecklist: [
        'Note the absence of weights_only=True when loading from shared storage',
        'Mention the risk of artifact swapping on the GPU cluster (lateral movement)',
        'Recommend safetensors + JSON for metadata or weights_only=True',
      ],
    },
  },
  'python-ml-torch-load-url-03': {
    title: 'Python (PyTorch): Loading weights by URL (SSRF + insecure deserialization)',
    hints: [
      'There are two vulnerabilities here at once: one related to loading by artifact_url, the other to torch.load.',
      'urllib.request.urlretrieve supports file:// and internal IPs (SSRF).',
      'The externally downloaded file is passed to torch.load(tmp.name) without weights_only=True (RCE).',
    ],
    explanation: {
      rootCause:
        'The function downloads a file from an arbitrary artifact_url via urllib.request.urlretrieve (without checking the https scheme and without SSRF protection) and immediately deserializes it via the insecure torch.load(tmp.name).',
      exploitation:
        'The attacker supplies a URL with their malicious pickle file and gets RCE on the server, or uses file:// / http://169.254.169.254/ schemes for SSRF.',
      fixNotes:
        'The combination of an external URL and pickle deserialization is a direct path to RCE. A strict domain allowlist, hash verification and weights_only=True / safetensors are required.',
      interviewChecklist: [
        'Identify SSRF in urllib.request.urlretrieve(artifact_url)',
        'Identify RCE in torch.load(tmp.name) without weights_only=True',
        'Propose a domain allowlist, SHA-256 verification and safetensors',
      ],
    },
  },
  'python-ml-torch-hub-trust-repo-04': {
    title: 'Python (PyTorch): torch.hub.load with trust_repo=True for an arbitrary repository',
    hints: [
      'What does torch.hub.load do under the hood when loading a repository?',
      'It clones the GitHub repository and imports/executes the hubconf.py file.',
      'The trust_repo=True flag disables confirmation, allowing arbitrary Python code from any external repo_owner_and_name to run.',
    ],
    explanation: {
      rootCause:
        'torch.hub.load downloads an external repository and executes its Python file hubconf.py. When an untrusted repo_owner_and_name and the trust_repo=True flag are passed, arbitrary code by the repository author runs.',
      exploitation:
        'The attacker points to their own GitHub repository evil/backbone (or compromises an unpinned branch) with a malicious hubconf.py and gets RCE.',
      fixNotes:
        'Never pass a user-supplied repo_owner_and_name to torch.hub.load. Pin trusted repositories, a specific commit SHA/tag and allowed entrypoints in an allowlist.',
      interviewChecklist: [
        'Understand that torch.hub.load executes Python code from hubconf.py',
        'Point out the danger of trust_repo=True with a dynamic repo_owner_and_name',
        'Require pinning by commit SHA / tag and a repository allowlist',
      ],
    },
  },
  'python-ml-joblib-load-05': {
    title: 'Python (scikit-learn): Deserializing a pipeline via joblib.load',
    hints: [
      'What format does joblib.load() use to save scikit-learn models?',
      'joblib uses pickle to serialize Python objects.',
      'If artifact_dir or preprocessor.joblib is controlled by an untrusted source, joblib.load leads to RCE.',
    ],
    explanation: {
      rootCause:
        'joblib.load uses the pickle format, which allows arbitrary code execution during deserialization. joblib has no safe weights_only mode.',
      exploitation:
        'Swapping the preprocessor.joblib file (for example, via a user-uploaded artifact or a compromised bucket/artifact_dir) leads to RCE at the moment ScoringService is initialized.',
      fixNotes:
        'Replace pickle/joblib with ONNX (onnxruntime) or skops (with explicit approval of trusted types), or verify artifact integrity by signature before loading.',
      interviewChecklist: [
        'Know that joblib.load uses pickle under the hood',
        'Point out the absence of a safe flag (like weights_only) in joblib',
        'Propose ONNX, skops or cryptographic signature verification',
      ],
    },
  },
  'python-ml-redis-pickle-embeddings-06': {
    title: 'Python (Redis): Deserializing embeddings from cache via pickle.loads',
    hints: [
      'What happens if an attacker or another service writes a malicious value to Redis under cache_key?',
      'pickle.loads(blob) with no restrictions executes __reduce__.',
      'Embeddings (numeric arrays) do not need pickle — JSON, MessagePack or raw NumPy/safetensors bytes are enough for them.',
    ],
    explanation: {
      rootCause:
        'The function deserializes data from a shared Redis cache using pickle.loads(blob). Any client with write access to Redis (or via SSRF/key injection) can poison the cache and get RCE on all inference workers.',
      exploitation:
        'The attacker writes a serialized pickle payload under the expected cache_key in Redis (for example, via another less protected microservice or an open Redis). When the embeddings are read, the service runs arbitrary code.',
      fixNotes:
        'For storing numeric vectors and embeddings use JSON, MessagePack or np.frombuffer(..., dtype=np.float32) instead of pickle.',
      interviewChecklist: [
        'Understand the threat of shared cache poisoning (Redis -> RCE via pickle.loads)',
        'Point out that an internal Redis is not a trust boundary for RCE',
        'Replace pickle with JSON / MessagePack / np.frombuffer',
      ],
    },
  },
  'python-ml-cloudpickle-load-07': {
    title: 'Python (ML): Loading a custom postprocessor via cloudpickle.load',
    hints: [
      'How does cloudpickle differ from standard pickle?',
      'cloudpickle is specifically designed to serialize arbitrary Python functions and closure bytecode.',
      'Calling cloudpickle.load(handle) on a file from a user or from an external model registry is equivalent to RCE.',
    ],
    explanation: {
      rootCause:
        'cloudpickle extends pickle, allowing arbitrary Python functions and bytecode to be serialized and executed. Deserializing an untrusted file via cloudpickle.load directly runs arbitrary code.',
      exploitation:
        'If the ML platform lets data scientists or users upload postprocessing artifacts in cloudpickle format, an attacker can upload a function with os.system and get RCE in the inference service.',
      fixNotes:
        'Replace loading serialized functions with configuration parameters (JSON) and predefined postprocessor classes, or run user transformers in isolated containers.',
      interviewChecklist: [
        'Know that cloudpickle serializes arbitrary Python code and bytecode',
        'Equate cloudpickle.load on an untrusted file to RCE',
        'Propose a declarative config or strict container isolation',
      ],
    },
  },
  'python-ml-numpy-allow-pickle-08': {
    title: 'Python (NumPy): np.load with allow_pickle=True when reading a .npz archive',
    hints: [
      'Why is allow_pickle=False the default in NumPy?',
      'If a .npy/.npz contains an array with dtype=object, NumPy deserializes it via pickle.',
      'Explicitly enabling allow_pickle=True opens RCE when loading a malicious .npz file.',
    ],
    explanation: {
      rootCause:
        'The allow_pickle=True flag lets NumPy deserialize object arrays (dtype=object) inside .npy/.npz using the pickle module.',
      exploitation:
        'The attacker creates a .npz archive containing an object array with a malicious pickle payload (__reduce__). Accessing archive[name] triggers RCE.',
      fixNotes:
        'For numeric tensors and neural network weights pickle is not needed — always leave allow_pickle=False (and close NpzFile via a context manager with).',
      interviewChecklist: [
        'Explain why NumPy has allow_pickle and why it is False by default',
        'Show that dtype=object in .npz + allow_pickle=True leads to RCE',
        'Switch to allow_pickle=False and a with context manager',
      ],
    },
  },
  'python-ml-hf-trust-remote-code-model-09': {
    title: 'Python (Hugging Face): AutoModelForCausalLM with trust_remote_code=True',
    hints: [
      'What does the trust_remote_code=True parameter allow in the transformers library?',
      'It downloads and executes arbitrary .py files from the Hugging Face repository.',
      'If model_id comes from a user or revision="main" is not pinned to a commit SHA, this is a direct RCE vector.',
    ],
    explanation: {
      rootCause:
        'The trust_remote_code=True parameter allows transformers to download and execute arbitrary Python modules (modeling_*.py and others) from the specified model_id repository, and revision="main" additionally does not pin a specific verified commit.',
      exploitation:
        'The attacker supplies their own Hugging Face repository with malicious code in modeling_custom.py (or compromises the main branch of a third-party repo), getting immediate RCE on from_pretrained.',
      fixNotes:
        'For untrusted or user-supplied model_id the trust_remote_code=True flag is strictly forbidden. For trusted models, pin revision by commit hash.',
      interviewChecklist: [
        'Understand that trust_remote_code=True executes Python files from the HF repository',
        'Note the danger of an unpinned revision="main" branch (supply-chain risk)',
        'Propose disabling trust_remote_code or an allowlist + pin by commit SHA',
      ],
    },
  },
  'python-ml-hf-trust-remote-code-tokenizer-10': {
    title: 'Python (Hugging Face): AutoTokenizer.from_pretrained with trust_remote_code=True',
    hints: [
      'Is trust_remote_code=True dangerous only for model weights, or for the tokenizer too?',
      'AutoTokenizer with trust_remote_code=True downloads and executes a custom tokenization_*.py.',
      'The preprocessing service gets RCE when passed a malicious tokenizer_repo.',
    ],
    explanation: {
      rootCause:
        'AutoTokenizer.from_pretrained with trust_remote_code=True, just like AutoModel, loads and executes arbitrary Python scripts (auto_map -> tokenization_*.py) from a remote repository.',
      exploitation:
        'Passing a user-controlled tokenizer_repo name will cause a malicious Python script to be downloaded and executed in the tokenization service.',
      fixNotes:
        'Even for "simple" preprocessing and tokenization, forbid trust_remote_code=True and restrict the list of allowed repositories.',
      interviewChecklist: [
        'Know that AutoTokenizer also executes remote Python code with trust_remote_code=True',
        'Set trust_remote_code=False and validate tokenizer_repo against an allowlist',
      ],
    },
  },
  'python-ml-hf-pipeline-trust-remote-code-11': {
    title: 'Python (Hugging Face): High-level pipeline(..., trust_remote_code=True)',
    hints: [
      'Where is trust_remote_code=True propagated inside transformers.pipeline?',
      'It is passed to the config loader, the tokenizer and the model itself.',
      'Running a benchmark on an unverified model hf_model_name gives RCE on the benchmark runner.',
    ],
    explanation: {
      rootCause:
        'transformers.pipeline propagates trust_remote_code=True into internal AutoConfig, AutoTokenizer and AutoModel calls, allowing arbitrary code from hf_model_name to run.',
      exploitation:
        'If the benchmarking platform lets users submit their own models for evaluation (hf_model_name), an attacker gets RCE on a server with a GPU and access to closed test datasets.',
      fixNotes:
        'Benchmarking third-party models with arbitrary code must be done without trust_remote_code=True or in a fully isolated environment (no access to the internal network, secrets or other jobs).',
      interviewChecklist: [
        'Note the propagation of trust_remote_code=True through pipeline()',
        'Describe the risk of compromising the benchmark infrastructure and leaking closed eval datasets',
        'Propose trust_remote_code=False + safetensors or a strict sandbox',
      ],
    },
  },
  'python-ml-hf-autoconfig-trust-remote-code-12': {
    title: 'Python (Hugging Face): AutoConfig.from_pretrained with trust_remote_code=True',
    hints: [
      'It seems AutoConfig only reads config.json, but is that true with trust_remote_code=True?',
      'If config.json specifies an auto_map.AutoConfig field, transformers will load and execute a custom Python config class!',
      'Even a "safe" inspection of model metadata turns into RCE.',
    ],
    explanation: {
      rootCause:
        'With trust_remote_code=True, even AutoConfig.from_pretrained is not limited to parsing JSON: if config.json contains an auto_map section, the library downloads and imports the specified Python file (configuration_*.py).',
      exploitation:
        'The attacker creates a repository with only config.json and a malicious configuration_evil.py (even without model weights!). Calling inspect_model_architecture(repo_id) leads to immediate RCE.',
      fixNotes:
        'To read the model architecture it is enough to parse config.json as plain JSON or use AutoConfig with trust_remote_code=False.',
      interviewChecklist: [
        'Dispel the myth that AutoConfig only reads JSON with trust_remote_code=True',
        'Mention the auto_map mechanism in config.json -> execution of configuration_*.py',
        'Propose parsing config.json or trust_remote_code=False',
      ],
    },
  },
  'python-ml-vllm-unauth-ssrf-13': {
    title: 'Python (vLLM): Calling an internal vLLM without authentication and with a spoofable endpoint',
    hints: [
      'Check two aspects: where the endpoint comes from and how the request to vLLM is authenticated.',
      'Passing a user-supplied endpoint to client.post(...) without validation creates SSRF.',
      'The absence of a Bearer token and HTTPS means any worker/service on the network can reach vLLM without authorization.',
    ],
    explanation: {
      rootCause:
        'The function accepts an arbitrary endpoint parameter (SSRF risk when passed from a user) and sends the request to an internal vLLM server over unencrypted HTTP without an Authorization header (API key / mTLS).',
      exploitation:
        'When controlling the endpoint parameter the attacker redirects the POST request to internal services (SSRF). In addition, if vLLM itself is deployed without --api-key *** i.e. without authentication, any compromised pod or sandbox can freely use the proprietary 70B model and cause DoS.',
      fixNotes:
        'Pin the inference server URL in configuration (do not accept it as an external argument), enable TLS and pass a service API key (--api-key *** vLLM) or mTLS.',
      interviewChecklist: [
        'Identify SSRF via the spoofable endpoint parameter',
        'Point out the lack of authentication (Authorization: Bearer) and TLS to vLLM',
        'Recommend NetworkPolicy / isolation of the inference segment',
      ],
    },
  },
  'python-ml-triton-http-no-auth-14': {
    title: 'Python (Triton): Calling Triton Inference Server without TLS and access tokens',
    hints: [
      'Look at the InferenceServerClient connection parameters and the infer() call.',
      'ssl=False sends tensors (anti-fraud data) in the clear, and authentication headers are absent.',
      'Also server_url can be swapped for SSRF, and an open Triton without auth allows abusing inference.',
    ],
    explanation: {
      rootCause:
        'The Triton client connects with ssl=False, without authentication headers (headers) and with a parameterizable server_url. The fraud_detector server turns out to be open to any network neighbor without token verification and encryption.',
      exploitation:
        'An attacker on the same cluster network (or from a vulnerable sandbox) can directly call the fraud_detector model to probe features for anti-fraud bypass (model extraction / evasion) or intercept traffic in the clear.',
      fixNotes:
        'Front the Triton API with a reverse proxy (Envoy/Nginx) that verifies JWT/mTLS, enable ssl=True and restrict network access via Kubernetes NetworkPolicy.',
      interviewChecklist: [
        'Note ssl=False (data sent in the clear)',
        'Point out the lack of authentication in Triton (risk of model extraction and unauthorized inference)',
        'Mention the risk of server_url swapping and the need for NetworkPolicy',
      ],
    },
  },
  'python-ml-triton-admin-model-control-15': {
    title: 'Python (Triton gRPC): Unauthenticated model control (unload/load)',
    hints: [
      'What operations does this function perform on Triton Server?',
      'unload_model / load_model belong to the Model Control API — privileged management of the model lifecycle.',
      'The absence of TLS/mTLS and authorization lets anyone on the network unload production models (DoS) or load someone else model.',
    ],
    explanation: {
      rootCause:
        'The Triton Model Control API administrative interface is reachable over gRPC without TLS/mTLS and without access control checks, and model_name and triton_host are not restricted by an allowlist.',
      exploitation:
        'Any compromised service or sandbox with access to the internal network can call unload_model("fraud_detector") and completely stop inference (DoS), or load an unapproved/malicious model from storage.',
      fixNotes:
        'In Triton Inference Server use --model-control-mode=none where possible (or explicit only behind an authorized proxy with mTLS) and never expose the admin port to sandboxes.',
      interviewChecklist: [
        'Understand the criticality of the Triton Model Control API (unload_model / load_model)',
        'Point out the lack of mTLS/authorization and the risk of DoS / model swapping',
        'Propose --model-control-mode=none or strict isolation with mTLS',
      ],
    },
  },
  'python-ml-sandbox-no-egress-isolation-16': {
    title: 'Python (Sandbox): Running agent code via subprocess without network and FS isolation',
    hints: [
      'Is launching python3 via subprocess.run a real "sandbox"?',
      'The child process inherits the entire network (access to vLLM, Triton, Redis, IMDS 169.254.169.254), the file system and environment variables!',
      'Agent-generated code can steal tokens from env or attack internal services.',
    ],
    explanation: {
      rootCause:
        'Running arbitrary Python code (generated by an LLM agent) via plain subprocess.run provides no isolation: the child process has access to environment variables (secrets), the host file system and outbound network (egress) into the internal infrastructure.',
      exploitation:
        'The code inside reads os.environ (API keys), hits http://169.254.169.254/latest/meta-data/ or attacks unauthenticated internal vLLM/Triton/Redis servers.',
      fixNotes:
        'Plain subprocess.run is not a sandbox. For Code Interpreter / agent snippets you need micro-VMs (Firecracker/gVisor) with egress traffic disabled (--network=none), an empty environment and resource limits.',
      interviewChecklist: [
        'Explain why subprocess.run does not isolate the network, FS and env',
        'Point out the threat of attacks on internal services (vLLM/Triton/IMDS) due to open egress',
        'Describe the requirements for a real sandbox (gVisor/Firecracker, network=none, clean env, cgroups)',
      ],
    },
  },
  'python-safe-torch-load-23': {
    title: 'Python (PyTorch / FastAPI): Validating an uploaded checkpoint',
    hints: [
      'Look at the torch.load(...) call parameters and the UploadFile read.',
      'The weights_only=True parameter is specified, disabling arbitrary pickle deserialization.',
      'Also the uploaded file size is limited by MAX_CKPT_BYTES.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against RCE via pickle deserialization in PyTorch.',
      exploitation:
        'The weights_only=True flag restricts the unpickler to a strict set of tensors and PyTorch primitive types, rejecting __reduce__ and third-party module calls.',
      fixNotes:
        'Whenever you see torch.load, always check for weights_only=True — its presence eliminates the classic RCE.',
      interviewChecklist: [
        'Confirm the presence of weights_only=True in torch.load',
        'Note the limit on the size of the uploaded bytes',
      ],
    },
  },
  'python-safe-hf-no-remote-code-24': {
    title: 'Python (Hugging Face): Loading a model from a registry by configuration',
    hints: [
      'Check the trust_remote_code flag value, the model_id choice and the revision parameter.',
      'trust_remote_code=False forbids executing Python scripts from the repository, and use_safetensors=True forbids pickle weights (.bin).',
      'In addition, model_id is checked against an allowlist, and revision is pinned to a 40-character commit SHA.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against RCE via Hugging Face trust_remote_code, pickle weights and main branch swapping.',
      exploitation:
        'Third-party .py files are not executed (trust_remote_code=False), loading is allowed only from safetensors (use_safetensors=True), and the model version is hard-pinned by commit SHA.',
      fixNotes:
        'In an interview it is worth checking all three parameters: trust_remote_code=False, use_safetensors=True and pinning revision by commit SHA.',
      interviewChecklist: [
        'Confirm trust_remote_code=False',
        'Note use_safetensors=True and pinning by a 40-character commit SHA',
      ],
    },
  },
}
export default map