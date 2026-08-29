# Executive Summary: Azure NHI-Visualizer (Non-Technical Guide)

This document explains the **Azure NHI-Visualizer** in plain English. It is designed for managers, business leaders, and non-technical stakeholders to understand what this system is, why it is important, and how it protects our digital assets.

---

## 1. What is this Project? (The 30-Second Summary)

Think of our company’s cloud computing network (Azure) as a massive, secure office building. 

In this building, we have human employees who log in with passwords. However, we also have **"Robot Workers"**—automated computer accounts (technically called *Non-Human Identities* or *Service Principals*) that run background tasks, update databases, and connect different systems together.

The **Azure NHI-Visualizer** is an interactive visual map and security dashboard for these Robot Workers. It does three main things:
1. **Maps out the building**: It draws a visual diagram showing which robots have keys to which rooms.
2. **Rates the danger**: It assigns a risk score (from 0 to 100) to each robot, showing how much damage could happen if that robot was "hijacked" by a hacker.
3. **Simulates safety drills**: It lets security managers practice revoking a key or changing a lock in a simulated environment, showing them if it stops a hacker *before* they make any changes in the real cloud environment.

---

## 2. The Problem: The Danger of "Robot Workers" (NHIs)

Why do we need a special tool for automated accounts?

| Attribute | Human Employees | Robot Workers (NHIs) |
| :--- | :--- | :--- |
| **Log-in Security** | Have Multi-Factor Authentication (MFA / text codes) and change passwords often. | Do not use MFA; passwords/keys are often written in code and rarely changed. |
| **Permissions** | Restricted to their specific job description. | Often granted massive, sweeping administrative powers to make setups "easy." |
| **Visibility** | Monitored by security teams who track unusual logins. | Often ignored or forgotten until a security breach occurs. |

### The "Chain of Keys" Analogy (Lateral Movement)
If a hacker steals a password for a low-level robot worker (e.g., a simple reporting bot), they don't stop there. They look at what that robot is allowed to access:
- Perhaps the reporting bot has the key to a Key Vault (a digital safe).
- Inside that safe, another robot's master key is stored.
- The hacker steals that master key, logs in as the second robot, and now has access to the entire directory.

In security, this is called **Lateral Movement**. The hacker climbs a chain of keys from a minor account to get full control of our system.

---

## 3. How the Visualizer Helps (Core Features Explained Simply)

The dashboard provides four powerful tools to help our security teams:

### 1. The Interactive Key Map (Visual Graph)
Instead of looking at thousands of lines of code or spreadsheets, the security team sees a visual flow diagram (from left to right):
* **Nodes (Circles & Shapes)**: Represent the robot workers and the valuable rooms (Resource Groups, Storage Units, and Key Safes).
* **Edges (Connecting Lines)**: Represent the keys (permissions) linking them.
* **Colors**: Color-coded by risk (Red = Critical, Orange = High, Yellow = Medium, Green = Low).
* **Spotlight Mode**: If an analyst clicks on a robot, the map instantly dims everything else, showing only the path a hacker could take if they compromised that specific robot.

### 2. The Security Hazard Rating (Risk Scoring)
Every robot worker gets a score from **0.00 (Perfectly Safe) to 100.00 (Extremely Dangerous)**. This score is calculated based on:
* **Privilege Level**: How powerful are the keys this robot holds?
* **Traffic Centrality**: How many attack paths go through this robot? Is it a popular stepping stone?
* **Hygiene**: Has the password expired or been left unrotated for a long time?
* **Reachability**: How many total rooms can be unlocked if a hacker controls this robot?

### 3. The Security Drill Sandbox (What-If Simulation)
In a real cloud network, revoking a key might accidentally break a live application. 
The visualizer includes a risk-free **"What-If" sandbox**:
* Analysts can say: *"What if we take away this specific key from Robot A?"* or *"What if we rotate this expired password?"*
* The simulator duplicates the map in-memory and shows the results: *"Taking away this key shrinks the robot's damage potential (blast radius) by 45% and successfully blocks the hacker from reaching the main vault."*
* The real cloud environment is **never touched** during this test, preventing accidental business disruptions.

### 4. The Smart Advisor (Remediation Recommender)
Instead of forcing analysts to guess how to fix a security issue, the system automatically runs mathematical tests on all possible fixes. It then displays a plain-English message:
> **Recommendation**: "Revoke the *AccessPolicy* key held by *Reporting-Bot-08*. This will remove 3 rooms from its reach, reducing its threat score by 25%. If you cannot do this, rotate its stale password immediately."

---

## 4. How the Security Team Uses This System

Here is a typical workflow showing the dashboard in action:

```
[1. View Dashboard] ──▶ Identify Red (Critical) Robots in the Risk Table
                              │
                              ▼
[2. Investigate]    ──▶ Click the Robot to see its visual "Blast Radius" path
                              │
                              ▼
[3. Sandbox Test]   ──▶ Simulate taking away a specific key in the "What-If" panel
                              │
                              ▼
[4. Verify Success] ──▶ Confirm the visual path to the main vault disappears
                              │
                              ▼
[5. Real Fix]       ──▶ Safely apply the verified change in the actual Azure settings
```

---

## 5. Summary of Key Benefits

* **No More Guesswork**: Shows the exact paths hackers use to escalate privileges.
* **Saves Time**: Translates complicated Azure security rules into a simple, interactive map.
* **Prevents Outages**: The "What-If" simulation ensures we don't break our applications while trying to secure them.
* **Prioritizes Actions**: The 0–100 score tells the security team exactly which robot to fix first.
