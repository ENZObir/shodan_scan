# Shodan Scanner

Script Python pour rechercher et analyser des hôtes via l'API Shodan.

---

## Prérequis

- Python 3.8+
- Une clé API Shodan : [https://account.shodan.io](https://account.shodan.io)

---

## Installation

### 1. Cloner / télécharger le projet

```bash
cd C:\Users\PC\Documents\Code\Test
```

### 2. Créer un environnement virtuel

**Windows**
```cmd
python -m venv venv
```

**Mac / Linux**
```bash
python3 -m venv venv
```

---

### 3. Activer l'environnement virtuel

**Windows (CMD)**
```cmd
venv\Scripts\activate
```

**Windows (PowerShell)**
```powershell
venv\Scripts\Activate.ps1
```

**Mac / Linux**
```bash
source venv/bin/activate
```

---

### 4. Installer les dépendances

```bash
pip install -r requirements.txt
```

---

### 5. Configurer la clé API

Dans `shodan_scanner.py`, remplacez la ligne :

```python
API_KEY = "VOTRE_CLE_API_SHODAN"
```

par votre clé API Shodan.

---

## Utilisation

### Rechercher des hôtes

```bash
python shodan_scanner.py search "apache port:80"
python shodan_scanner.py search "port:22 country:FR" --limit 20
```

### Obtenir les infos d'une IP

```bash
python shodan_scanner.py host 8.8.8.8
```

### Afficher votre IP publique

```bash
python shodan_scanner.py myip
```

### Infos du compte API

```bash
python shodan_scanner.py account
```

### Exporter les résultats en JSON

```bash
python shodan_scanner.py export "nginx" --limit 50 --output resultats.json
```

---

## Désactiver l'environnement virtuel

```bash
deactivate
```
