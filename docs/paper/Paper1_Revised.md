# Operation Cactus: Behavioral Traffic Analysis and Covert Channel Detection for Encrypted Network Threats

**A Synthetic Baseline Benchmark of Gradient-Boosted, Kernel, and Linear Classifiers for the FlowSight and CoverTrace Detection Modules**

**Ayush Rathod, Sharukh Khan, Shivansh Tripathi, Bhargav Moray, Gerard Deepak, Shalini Ranjan**  
*Department of Computer Science & Engineering (Cyber Security), Dayananda Sagar Academy of Technology and Management, Bengaluru, India*

---

## Abstract
Modern enterprises rely heavily on TLS 1.3, QUIC, and DNS-over-HTTPS, which renders conventional payload inspection largely ineffective. Attackers have taken notice: covert channels hidden in DNS subdomain labels, ICMP echo timing, and HTTP header fields now offer a low-bandwidth path for data theft that most perimeter tools miss entirely. We built Operation Cactus to close that gap. The system combines FlowSight, a module that tracks packet-level flow metadata (log-mean size, variance, inter-arrival time, burst ratio), with CoverTrace, which computes four protocol-aware indicators (Shannon entropy over DNS subdomains, a chi-square test on ICMP inter-packet delays, an HTTP header anomaly index, and a protocol structural deviation score). Together these form an eight-feature vector that we feed into Logistic Regression, an RBF-kernel SVM, and XGBoost. Training and testing used 1,000 synthetic flow records carrying 4% Gaussian measurement jitter and 4% random label flips (40 inverted instances; final split: 496 benign, 504 covert). On the held-out 200-record test partition (99 benign, 101 covert), Logistic Regression hit 95.00% accuracy (190/200 correct), 95.05% recall, 0.9520 ROC-AUC, and 0.9554 PR-AUC. SVM matched the accuracy at 95.00% with a lower ROC-AUC of 0.9364, while XGBoost reached 94.50% (189/200, 94.06% recall, 0.9377 ROC-AUC). In ablation experiments a simple entropy threshold ($H \ge 3.5$) scored 92.00% accuracy; FlowSight alone reached 94.50% (0.9449 ROC-AUC); CoverTrace alone reached 95.00% (0.9517 ROC-AUC); and the fused set produced the best discrimination (0.9520 ROC-AUC). Permutation importance allocated 79.4% of normalized weight to CoverTrace and 20.6% to FlowSight. Across 10 seeds (42 to 51), Logistic Regression averaged $0.9625 \pm 0.0053$ accuracy with a true positive rate of $0.9403 \pm 0.0445$ at 5% false positive rate. These numbers set a working baseline for the detection layer ahead of live PCAP ingestion and honeypot redirection through MimicNet.

*Index Terms*—covert channel detection, encrypted network traffic analysis, DNS tunneling, information-theoretic detection, Shannon entropy, chi-square timing tests, machine learning baseline, ablation analysis, threat modeling.

---

## I. Introduction
TLS 1.3 and QUIC have changed the game for network defenders. Almost everything on the wire is now encrypted, which is good for privacy but terrible for security monitoring. Deep packet inspection, the workhorse of enterprise IDS for two decades, simply cannot read modern encrypted sessions. Attackers know this. They tunnel C2 traffic or stolen files through protocol fields that firewalls treat as harmless: DNS query labels, ICMP echo sequences, custom HTTP headers. These channels carry only small volumes of data, but they ride on approved ports and valid protocol envelopes, so signature-based tools wave them through without a second look.

Operation Cactus was designed around this blind spot. It runs two cooperating detection modules. FlowSight watches packet headers and pulls out flow-level statistics: how big packets are, how quickly they arrive, whether they cluster into bursts. It never touches payload bytes, so it works across any encrypted session. CoverTrace takes a different angle. It measures Shannon entropy on DNS query names, runs chi-square goodness-of-fit tests against expected ICMP timing, and flags structural oddities in HTTP headers. The question we try to answer here is straightforward: can off-the-shelf classifiers, trained on these eight features together, tell covert tunnels apart from normal traffic? And how much of the signal comes from each module?

A third component, MimicNet, spins up containerized honeypots to interact with entities that the detection layer flags. Because MimicNet handles adversary engagement rather than passive classification, we evaluate it in a separate companion paper. Everything reported here concerns the detection baseline only.

---

## II. Related Work
When payloads are encrypted, flow metadata is the main thing defenders have left to work with. Roy et al. [8] showed that packet length distributions and inter-packet timing carry enough discriminative signal to classify encrypted application flows at low latency, without ever looking inside the payload. FlowSight borrows that idea directly.

Covert timing channel detection goes back over twenty years. Cabuk et al. [2] were among the first to show that variance in inter-packet delay can expose IP timing channels. Gianvecchio and Wang [3] pushed this further with Shannon and conditional entropy metrics that pick up subtle timing modulations buried in what looks like ordinary renewal traffic. CoverTrace's ICMP timing analysis draws directly from their work. More recently, the SnapCatch system [4] paired inter-packet delay state matrices with ML classifiers to automate the detection of timing-based covert channels.

DNS tunnel detection follows a similar trajectory. Chowdhary et al. [5] combined recursive cache-miss dynamics with lexical query features to flag exfiltration. Khodjaeva [6] found that adding character entropy to flow records gives Random Forest classifiers a substantial boost when detecting DNS-over-HTTPS tunnels. On the HTTP side, Graniszewski et al. [7] studied SOMSteg, a framework for hiding data in HTTP headers, which is what motivated CoverTrace's header anomaly scoring.

Most prior studies look at flow statistics or at protocol-specific covert channels, but rarely both under one benchmarking framework. Undergraduate capstone projects, in particular, seldom combine the two. Our evaluation does exactly that: it tests both feature families on a shared dataset and a single reproducible pipeline.

---

## III. Problem Statement
Building a covert channel detector means juggling two things that work against each other. You need high recall so that slow, low-bandwidth exfiltration does not slip through. But you also need a low false positive rate, because SOC analysts have limited bandwidth of their own. In production networks, covert traffic is an extreme minority of total volume. If the detector misses it, data walks out the door. If it cries wolf too often, analysts stop paying attention.

So we ask a concrete question: can a classifier trained on FlowSight flow statistics and CoverTrace covert indicators reliably separate the two classes when there is measurement noise and mislabelled records in the data? We try three models: Logistic Regression as a linear baseline, an RBF-kernel SVM, and XGBoost for gradient-boosted trees. All three see the same features and the same train-test split. We pick covert-class recall as the primary metric because, in security operations, a missed exfiltration is far costlier than a false alarm.

---

## IV. Methodology
The experimental pipeline has six stages: data generation, noise injection, stratified partitioning, feature scaling, model training, and held-out evaluation. All three classifiers operate on the same eight-column feature matrix and identical splits, so any performance differences come from the model itself.

### A. Synthetic Dataset Construction
We synthesize 1,000 flow instances using the script `eval/paper_baseline.py`, pinned to random seed 42 for reproducibility. The initial population is evenly split: 500 benign records and 500 covert-channel records (Table I).

Each feature value comes from an independent normal distribution $\mathcal{N}(\mu, \sigma^2)$ whose parameters mirror empirical network behavior. Covert records get higher DNS entropy, larger ICMP delay chi-square values, elevated HTTP anomaly scores, and more protocol structural deviation, plus smaller packets and tighter inter-arrival gaps. Benign records sit at the opposite end: low entropy, near-zero timing deviation, standard headers, and the kind of variable packet timing you see in real browsing. After generation we add two layers of noise. First, 4% Gaussian measurement jitter goes into every feature column to simulate sensor imprecision. Second, we randomly flip exactly 40 labels (4%), turning 22 benign records into covert and 18 covert into benign. That leaves the dataset at 496 benign and 504 covert after noise.

#### TABLE I: SYNTHETIC DATASET DISTRIBUTION
| Class | Samples | Percentage |
|---|---|---|
| Covert-channel-labelled | 504 | 50.4% |
| Benign | 496 | 49.6% |
| **Total** | **1000** | **100.0%** |

### B. Feature Construction and Preprocessing
We describe each flow with eight numerical features, four from each module:

- **FlowSight (4 features):** `flow_avg_pkt_size_log` gives the natural log of mean packet size in bytes; `flow_pkt_size_variance` is the sample variance of packet lengths; `flow_iat_mean_ms` records mean inter-arrival time in milliseconds; `flow_burst_ratio` counts the fraction of consecutive packets arriving less than 20.0 ms apart. We key flows on directional 5-tuples (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) and evaluate them over 30-second windows.
- **CoverTrace (4 features):** `dns_subdomain_entropy` is Shannon entropy computed over subdomain characters, but we zero it out when the label is shorter than 12 characters because short strings give unreliable entropy estimates. `icmp_timing_chi2` runs a 5-bin chi-square test against an expected 1.0 s ping cadence and requires at least 20 pings to fire; otherwise it returns 0.0. `http_header_anomaly_score` checks for missing standard headers (`Host`, `User-Agent`) and known tunneling prefixes (`x-data`, `x-tunnel`, `x-exfil`). `protocol_struct_deviation` flags unusual packet framing and non-standard TCP/IP flag combinations.

We split the noisy 1,000-record dataset 80:20 using stratified sampling (`random_state=42`). The training set has 800 records, the test set has 200: exactly 99 benign-labelled and 101 covert-labelled, because label flips happened before splitting. `StandardScaler` is fitted on the training partition only and then applied to both halves, so no test information leaks into training.

### C. Classification Models
- **XGBoost:** 200 boosting rounds, max tree depth 5, learning rate 0.1, row subsample 0.9, column subsample 0.9, random state 42, following the gradient-boosted tree framework of Chen and Guestrin [9].
- **SVM:** RBF kernel, regularization $C = 10$, $\gamma$ set to `'scale'`, Platt probability calibration turned on so we can compute ROC curves, random state 42.
- **Logistic Regression:** L2 penalty, $C = 1.0$, solver capped at 1,000 iterations, random state 42. This is a deliberately simple linear model intended as an interpretable baseline.

We did not tune hyperparameters. All three classifiers use their default settings so the numbers reflect baseline capability, not an overfit configuration.

### D. Module Positioning within Operation Cactus
The classifier sits at the junction where FlowSight and CoverTrace meet. FlowSight gives it flow metadata that survives encryption; CoverTrace gives it covert-channel indicators when protocol fields are visible. In the full system, any flow the classifier flags as covert gets handed off to MimicNet for honeypot engagement. MimicNet is out of scope here; we care only about the detection accuracy.

### E. Threat Model & Feature Observability
Under TLS 1.3, DoH, or DoT a passive network tap cannot read application-layer fields. That means CoverTrace's DNS entropy and HTTP anomaly scores are unavailable and default to 0.0 with a boolean `missing_mask`. FlowSight's four flow statistics and the ICMP timing feature stay observable at every collection point, so the system still has a viable degraded mode even when encryption hides everything else.

### F. Reproducibility and Experimental Controls
Every step of the pipeline, from data generation through noise injection, splitting, scaling, training, and evaluation, runs off random seed 42. Running `eval/paper_baseline.py` twice produces bitwise-identical output.

### G. Evaluation Metrics
TP, TN, FP, and FN stand for true positives, true negatives, false positives, and false negatives respectively. We report the following standard metrics:

$$\text{Accuracy} = \frac{\text{TP} + \text{TN}}{\text{TP} + \text{TN} + \text{FP} + \text{FN}}$$

$$\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}}, \quad \text{Recall} = \frac{\text{TP}}{\text{TP} + \text{FN}}$$

$$\text{Specificity} = \frac{\text{TN}}{\text{TN} + \text{FP}}, \quad F_1 = \frac{2 \times \text{Precision} \times \text{Recall}}{\text{Precision} + \text{Recall}}$$

Precision and recall focus on the covert class. ROC-AUC and PR-AUC capture how well the probability scores separate the classes across all possible thresholds.

#### TABLE II: IMPLEMENTATION CONFIGURATION
| Component | Configuration |
|---|---|
| Task | Binary classification (benign vs. covert channel) |
| Total records | 1000 synthetic (500 benign, 500 covert pre-noise) |
| Held-out test | 200 (99 benign / 101 covert, 80:20 stratified) |
| Feature vector | 8 dims (4 FlowSight + 4 CoverTrace) |
| Scaling | `StandardScaler`, train-fitted |
| XGBoost | 200 estimators, depth 5, LR 0.1 |
| SVM | RBF kernel, $C=10$, $\gamma=\text{scale}$ |
| Logistic Regression | L2-regularized, `max_iter=1000` |
| Noise model | 4% feature Gaussian jitter; 4% label flips (40 instances) |

---

## V. Implementation
Everything runs in Python. Logistic Regression and the SVM come from scikit-learn; XGBoost uses the xgboost package. We wrote one shared codebase so that feature processing, scaling, and evaluation happen identically for all three classifiers.

This benchmark tests whether the math and the feature pipeline work correctly on synthetic data. Plugging the winning model into FlowSight's C/libpcap capture engine and CoverTrace's live scoring routines is the next engineering step.

---

## VI. Results and Performance Evaluation
We ran all three classifiers on the 200-record held-out test partition (99 benign, 101 covert). Table III has the full numbers.

Logistic Regression and SVM both classify 190 out of 200 records correctly (95.00%). XGBoost gets 189 right (94.50%). The difference is a single extra false negative.

#### TABLE III: PERFORMANCE COMPARISON ON THE HELD-OUT SYNTHETIC TEST SET
| Model | Accuracy | Precision | Recall | F1 | Specificity | AUC |
|---|---|---|---|---|---|---|
| Logistic Regression | 95.00% | 95.05% | 95.05% | 95.05% | 94.95% | 0.9520 |
| SVM (RBF) | 95.00% | 95.05% | 95.05% | 95.05% | 94.95% | 0.9364 |
| XGBoost | 94.50% | 95.00% | 94.06% | 94.53% | 94.95% | 0.9377 |

### A. Confusion Matrix Analysis
*Fig. 1. Confusion matrices for XGBoost, SVM, and Logistic Regression on the held-out synthetic test set (`eval/results/fig1_confusion_matrices.png`).*

Looking at the confusion matrices in Fig. 1 at the standard 0.50 threshold: LR gets 94 TN, 96 TP, 5 FP, 5 FN. That is 10 total errors. SVM produces the exact same split. XGBoost has one extra miss (94 TN, 95 TP, 5 FP, 6 FN), giving it 11 errors.

It is worth noting that the false positive count is identical across all three models: five benign flows get flagged in every case. The gap between models shows up only on the false negative side, where XGBoost misses one more covert instance than the other two.

### B. ROC and AUC Analysis
*Fig. 2 & Fig. 3. ROC curve comparison (`eval/results/fig2_roc_curves.png`) and accuracy, precision, recall, and F1-score comparison (`eval/results/fig3_metrics_comparison.png`).*

Figs. 2 and 3 show how the models behave as we move the decision threshold. Logistic Regression has the best ROC-AUC at 0.9520 and PR-AUC at 0.9554, which tells us its probability scores are well-calibrated. XGBoost comes in at 0.9377 and SVM at 0.9364. The SVM's lower curve area likely reflects the difficulty Platt scaling has fitting a smooth sigmoid to RBF decision distances.

### C. Feature Contribution: FlowSight vs. CoverTrace
We looked at feature importance two ways. First, XGBoost's tree gain importance (Table IV) tells us which features the trees actually split on. Second, we ran permutation importance on the held-out test set. Both measures agree: CoverTrace does the heavy lifting. It accounts for 88.9% of tree gain and 79.4% of permutation weight. FlowSight picks up the remaining 11.1% and 20.6% respectively. The two biggest individual contributors are `protocol_struct_deviation` at 55.00% gain and `http_header_anomaly_score` at 28.84%.

#### TABLE IV: XGBOOST FEATURE IMPORTANCE BY MODULE
| Feature | Module | Importance |
|---|---|---|
| `protocol_struct_deviation` | CoverTrace | 55.00% |
| `http_header_anomaly_score` | CoverTrace | 28.84% |
| `flow_pkt_size_variance` | FlowSight | 3.47% |
| `flow_burst_ratio` | FlowSight | 2.60% |
| `dns_subdomain_entropy` | CoverTrace | 2.55% |
| `icmp_timing_chi2` | CoverTrace | 2.53% |
| `flow_iat_mean_ms` | FlowSight | 2.53% |
| `flow_avg_pkt_size_log` | FlowSight | 2.48% |

The takeaway is clear: protocol-level covert indicators carry most of the discriminative weight, but FlowSight's flow statistics are not noise. They provide a meaningful secondary signal and, critically, they remain available even when encryption makes CoverTrace features unobservable.

### D. Ablation Analysis & Feature Synergy
We ran four ablation configurations to see what each feature group contributes on its own. The simplest baseline, a hard threshold on DNS entropy at $H \ge 3.5$, gets 92.00% accuracy and 91.09% recall. Using only FlowSight's four flow features with Logistic Regression pushes accuracy to 94.50% and ROC-AUC to 0.9449, which is encouraging because those features survive any encryption scheme. CoverTrace alone hits 95.00% accuracy and 0.9517 ROC-AUC. And when we combine both sets, the fused model reaches 0.9520 ROC-AUC. The improvement over CoverTrace alone is small in absolute terms but consistent: FlowSight adds a bit of complementary information.

To check that our results are not an artifact of a single lucky split, we repeated the full pipeline across 10 random seeds (seeds 42 through 51). Logistic Regression averaged $0.9625 \pm 0.0053$ accuracy, $0.9652 \pm 0.0059$ ROC-AUC, and $0.9616 \pm 0.0091$ PR-AUC. At a 5% false positive rate the model caught $94.03\% \pm 0.0445$ of covert instances, which we consider a reasonable operating point for a first baseline.

### E. Threats to Validity
A few caveats apply. Our data comes from parametric normal distributions, not from live packet captures. The jitter and label noise make it less trivial than a clean synthetic set, but real enterprise traffic is multi-modal and messier than anything a Gaussian generator produces. We also used a balanced 50:50 class ratio, which does not reflect production networks where covert channels are extremely rare events.

So what this benchmark actually validates is the pipeline mechanics: feature extraction, fusion, scaling, and relative classifier ranking. We are not claiming evasion resistance or deployment readiness.

### F. Interpretation of the Benchmark Results
From a SOC perspective, the 5% FPR operating point is interesting. At that threshold the model catches 94.03% of covert tunnels. And because Operation Cactus routes flagged flows into MimicNet honeypots instead of dropping them, a false alarm does not kill a legitimate connection. It just redirects the session into a monitored sandbox where analysts can take a closer look.

The importance numbers justify the two-module architecture. CoverTrace provides the strongest signal when protocol fields are visible, while FlowSight keeps the lights on when everything is encrypted. Neither module alone matches the combined result.

---

## VII. Conclusion
We benchmarked an initial detection baseline that merges FlowSight flow metadata with CoverTrace protocol indicators. On the held-out test set Logistic Regression scored 95.00% accuracy (190/200), 95.05% recall, and 0.9520 ROC-AUC. Permutation importance assigned roughly 79.4% of decision weight to CoverTrace and 20.6% to FlowSight. FlowSight is the weaker contributor on paper, but it is the one that keeps working when transport encryption hides application fields.

These results confirm that the fused feature set works under controlled conditions. The next step is running the same classifiers on real PCAPs generated with `iodine` and `dnscat2` in our testbed lab, and wiring the detection output into MimicNet's containerized honeypots for end-to-end evaluation.

---

## References
[1] S. Zander, G. Armitage, and P. Branch, "A survey of covert channels and countermeasures in computer network protocols," *IEEE Communications Surveys & Tutorials*, vol. 9, no. 3, pp. 44–57, 2007.  
[2] S. Cabuk, C. E. Brodley, and C. Shields, "IP covert timing channels: design and detection," in *Proc. 11th ACM Conf. on Computer and Communications Security (CCS)*, 2004, pp. 178–187.  
[3] S. Gianvecchio and H. Wang, "Detecting covert timing channels: an entropy-based approach," in *Proc. 14th ACM Conf. on Computer and Communications Security (CCS)*, 2007, pp. 307–316.  
[4] S. Al-Eidi, O. Darwish, Y. Chen, and G. Husari, "SnapCatch: Automatic detection of covert timing channels using image processing and machine learning," *IEEE Access*, vol. 9, 2021, doi: 10.1109/ACCESS.2020.3046234.  
[5] A. Chowdhary, M. Bhowmik, and B. Rudra, "DNS tunneling detection using machine learning and cache miss properties," in *Proc. 5th Int. Conf. on Intelligent Computing and Control Systems (ICICCS)*, 2021, pp. 1225–1229.  
[6] Y. Khodjaeva, "Detecting malicious DNS tunnels via network flow entropy," M.S. thesis, Faculty of Computer Science, Dalhousie University, 2021.  
[7] W. Graniszewski, J. Krupski, and K. Szczypiorski, "SOMSteg — Framework for covert channel, and its detection, within HTTP," *Journal of Universal Computer Science*, vol. 24, no. 7, pp. 864–891, 2018.  
[8] S. Roy, T. Shapira, and Y. Shavitt, "Fast and lean encrypted Internet traffic classification," *Computer Communications*, vol. 186, pp. 166–173, 2022.  
[9] T. Chen and C. Guestrin, "XGBoost: A scalable tree boosting system," in *Proc. 22nd ACM SIGKDD Int. Conf. on Knowledge Discovery and Data Mining (KDD)*, 2016, pp. 785–794.  
