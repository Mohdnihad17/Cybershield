# CyberShield – Personal Cyber Safety Platform

CyberShield is a local web application for checking suspicious messages, URLs, websites, and password strength. Each scan gives a risk rating and explains which details influenced the result.

For example, enter **“Your account will be blocked. Send your OTP immediately.”** in the Scam Message Analyzer. The report highlights **“account will be blocked”** as a threat, **“Send”** and **“OTP”** as a request for a one-time password, and **“immediately”** as pressure to act.

## Features

| Tool | What it checks |
| --- | --- |
| **Scam Message Analyzer** | Detects common scam patterns such as fake KYC updates, OTP requests, payment demands, and job offers that ask for an upfront fee. Highlights the words behind each finding. |
| **URL Safety Checker** | Identifies the actual destination host, brand look-alikes, shortened links, and suspicious redirects. Includes reputation findings when available. |
| **Website Security Checker** | Checks certificate trust and expiry, HTTP security headers, domain age, and reputation. Reports inconclusive checks when a connection times out. |
| **Password Strength Checker** | Detects common passwords, simple sequences, repeated characters, and repeating blocks. Explains which patterns affected the strength estimate. |

The dashboard shows recent activity and a risk breakdown. Select a risk level to open matching records in **Scan History**.

## Technology

| Component | Technology |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Local scan history | SQLite |
| Message classifier | TF-IDF and logistic regression |
| Model training | scikit-learn |

## Run locally on Windows

Install Python 3, open the repository in VS Code, and open a PowerShell terminal at the repository root.

```powershell
cd .\cybershield\backend
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser. Keep the terminal open while using CyberShield. Press **Ctrl+C** to stop the server.

If your terminal is already in the `backend` folder containing `app.py`, skip the first command.

## How machine learning works

The message analyzer combines hand-written detection rules with a trained text classifier. The classifier uses individual words and two-word phrases to estimate how closely a message resembles scam examples from its training data.

By default, CyberShield records the model prediction and uses the rules to determine the displayed risk. In **hybrid mode**, a model warning can also raise a message to medium risk. The report shows which terms contributed most to the warning.

To enable hybrid mode, stop the server and run these commands from the same backend terminal:

```powershell
$env:CYBERSHIELD_ML_MODE = "hybrid"
.\venv\Scripts\python.exe app.py
```

Machine learning applies to message analysis. The URL, website, and password tools use their own checks.

## Evaluation results

| Tool | Evaluation size | Correctly flagged | False alarms | Accuracy |
| --- | ---: | ---: | ---: | ---: |
| Scam Message Analyzer in hybrid mode | 20 messages | 10 of 10 scams | 1 of 10 legitimate messages | 95% |
| URL Safety Checker in offline mode | 16 URLs | 8 of 8 suspicious URLs | 0 of 8 legitimate URLs | 100% |

These figures apply to the included evaluation set. Some examples informed earlier rule improvements, so performance on fresh, independently collected data still needs evaluation. Overall accuracy for the website and password checkers has not been measured.

To run the unit tests and reproduce the evaluation from the `backend` folder:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_phase1 -v
$env:CYBERSHIELD_ML_MODE = "hybrid"
.\venv\Scripts\python.exe -m tests.evaluate holdout.csv
```

## Train your own message model

Prepare separate training and evaluation CSV files with columns `text,label`. Use `scam` and `legit` as labels. Remove personal details and keep near-duplicate messages from the same campaign in one file.

From the `backend` folder, run:

```powershell
.\venv\Scripts\python.exe -m pip install scikit-learn
.\venv\Scripts\python.exe train_message_model.py --train my_train.csv --test my_test.csv
```

The script compares rules, ML, and hybrid detection, then saves the trained model to `analyzers/message_model.json`. Restart Flask to load it. The bundled model can run without installing scikit-learn.

## Privacy and configuration

- **Scan history** is stored locally in SQLite. Message records can include a text preview and matched phrases, so use anonymized examples for demonstrations.
- **Passwords** are evaluated in memory. CyberShield stores the assessment result without saving the entered password.
- **Website and reputation checks** use network access. To configure optional URLhaus and Google Safe Browsing keys, copy `cybershield/backend/.env.example` to `cybershield/backend/.env` and enter your keys there. Keep the populated `.env` file private.

## Explore the code

- [Frontend](cybershield/frontend/) — dashboard, scan forms, findings, and history.
- [Flask application](cybershield/backend/app.py) — application entry point and API routes.
- [Analyzers](cybershield/backend/analyzers/) — detection rules, message model, and reputation checks.
- [Model training script](cybershield/backend/train_message_model.py) — trains and evaluates the message classifier.
- [Tests and evaluation data](cybershield/backend/tests/) — unit tests, labeled examples, and evaluation scripts.
