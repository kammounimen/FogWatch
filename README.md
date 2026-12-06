# FogWatch : détection collaborative d'attaques SSH distribuées sur une architecture fog

> Projet académique (FSEG, 3e année). Trois sites « fog » surveillent chacun leur trafic avec **Suricata**
> et partagent leurs observations par **MQTT**. Un **corrélateur** additionne ce que chaque site voit et
> détecte une attaque discrète répartie sur plusieurs sites, qu'aucun site ne verrait seul. L'IP de
> l'attaquant est alors bloquée sur **tous** les sites avec **nftables**.

## Sommaire

- [Démo vidéo](#démo-vidéo)
- [Le problème](#le-problème)
- [Architecture](#architecture)
- [Prérequis](#prérequis)
- [Installation pas à pas](#installation-pas-à-pas)
- [Lancer la démonstration](#lancer-la-démonstration)
- [Configuration](#configuration)
- [Messages MQTT](#messages-mqtt)
- [Déploiement K3s (expérimental)](#déploiement-k3s-expérimental)
- [Dépannage](#dépannage)
- [Limites connues](#limites-connues)
- [Structure du dépôt](#structure-du-dépôt)
- [Références](#références)
- [Équipe](#équipe)

## Démo vidéo

<!--
  Remplacer la ligne ci-dessous par l'URL obtenue en glissant la vidéo (.mp4) dans l'éditeur
  du README sur github.com (elle ressemble à https://github.com/user-attachments/assets/xxxx).
  L'URL seule sur sa ligne affiche un lecteur vidéo.
-->
*Vidéo à venir.*

La vidéo montre, dans l'ordre : l'attaque lancée depuis la machine attaquante, chaque site qui ne voit
que 3 tentatives (aucune alerte locale), l'`[ALERTE GLOBALE]` du corrélateur, puis l'IP bloquée sur
les 3 sites (`sudo nft list set inet fogwatch blocked`).

## Le problème

Un IDS classique surveille son propre site avec un seuil (par exemple 5 tentatives SSH). Un attaquant
« low and slow » reste sous ce seuil sur chaque site (2 ou 3 tentatives par site) : aucun site ne lève
d'alerte. Si les sites partagent leurs comptes, la même IP apparaît sur plusieurs sites et l'attaque
devient visible.

## Architecture

```
                 Machine attaquante (hors cluster, hors allowlist)
                  |  3 tentatives SSH par site
        +---------+----------+---------------------+
        v                    v                     v
   Site A (master)        Site B                Site C
   Suricata               Suricata              Suricata
   fog-agent              fog-agent             fog-agent
   response-agent         response-agent        response-agent
        |  fog/<site>/events (comptes par IP)        |
        +-------------------+------------------------+
                            v
                  Broker MQTT (Mosquitto, sur le master)
                            v
                       Corrélateur (master)
                            |  fog/global/alerts + fog/<site>/block
                            v
                 response-agent de chaque site : IP bloquée (nftables)
```

| Composant | Fichier | Rôle |
|---|---|---|
| Règles Suricata | `detection/local.rules` | SID 9000001 : 1 alerte par tentative de connexion SSH (SYN). SID 9000002 : seuil local (5 SYN en 60 s) |
| Configuration Suricata | `detection/install-suricata.sh` | Copie les règles, règle `HOME_NET` et l'interface `tailscale0`, teste et redémarre Suricata |
| fog-agent | `fog-agent/agent.py` | Lit `eve.json`, compte les tentatives par IP (fenêtre glissante), alerte locale au seuil, publie sur MQTT |
| Corrélateur | `correlator/correlator.py` | Garde le dernier compte de chaque site par IP, déclenche l'alerte globale, ordonne le blocage |
| response-agent | `response-agent/respond.py` | Écoute `fog/<site>/block` et bloque l'IP (table nftables `fogwatch`, expiration automatique) |
| Attaque | `attack-scripts/distributed_scan.py` | Attaque distribuée discrète (N tentatives par site), sans dépendance |
| Conteneur / K3s | `fog-agent/Dockerfile`, `k8s/fog-agent-deployment.yaml` | Image du fog-agent et Deployment du site A |

## Prérequis

| Machine | Rôle | Logiciels |
|---|---|---|
| VM 1 | **Master + site A** | Suricata, Mosquitto, Python 3, paho-mqtt, nftables |
| VM 2 | **Site B** | Suricata, Python 3, paho-mqtt, nftables |
| VM 3 | **Site C** | Suricata, Python 3, paho-mqtt, nftables |
| Machine 4 | **Attaquant** | Python 3 seulement |

- Ubuntu Server 24.04 (ou plus récent) sur les 3 sites.
- **Tailscale** sur les 4 machines, dans le même tailnet.
- **La même version de Suricata** sur les 3 sites.
- L'attaquant ne doit être **ni un site, ni le master, ni un nœud K3s**, et son IP ne doit être dans
  aucune allowlist.

Adresses Tailscale utilisées dans ce document (à remplacer par les vôtres, `tailscale ip -4`) :

| Machine | IP |
|---|---|
| Master / site A | `100.103.105.18` |
| Site B | `100.75.234.57` |
| Site C | `100.78.123.31` |

> Ces IP sont aussi écrites **en dur** dans `attack-scripts/distributed_scan.py` (`SITES`) et dans
> `correlator/correlator.py` (`ALLOWLIST`) : les modifier si vos IP sont différentes.

## Installation pas à pas

### Étape 1 : sur chacun des 3 sites (A, B, C)

```bash
# 1. Nom unique (A, B ou C)
sudo hostnamectl set-hostname site-a
sudo tailscale set --hostname=site-a

# 2. Paquets
sudo apt update
sudo apt install -y suricata python3-paho-mqtt nftables mosquitto-clients

# 3. Code
git clone https://github.com/kammounimen/FogWatch.git
cd FogWatch

# 4. Configuration de Suricata (règles, HOME_NET = IP Tailscale de la VM, interface tailscale0)
bash detection/install-suricata.sh
```

Le script affiche à la fin la ligne `signatures processed` : elle doit être présente, sinon voir
[Dépannage](#dépannage).

Vérification rapide : depuis une autre machine, `nc -zv <IP du site> 22`, puis sur le site
`sudo tail -n 2 /var/log/suricata/eve.json` doit montrer une alerte `"signature_id":9000001`.

### Étape 2 : sur le master uniquement (broker MQTT)

```bash
sudo apt install -y mosquitto
echo -e "listener 1883 0.0.0.0\nallow_anonymous true" | sudo tee /etc/mosquitto/conf.d/lab.conf
sudo systemctl restart mosquitto
sudo systemctl enable mosquitto
```

> Mosquitto est ouvert **sans authentification** : acceptable en laboratoire sur un réseau Tailscale
> privé, à ne pas reproduire ailleurs.

Depuis les sites B et C, vérifier que le broker répond :

```bash
nc -zv 100.103.105.18 1883      # doit afficher "succeeded"
```

### Étape 3 : lancer les composants (un terminal par commande)

**Sur le master**, le corrélateur (il se connecte au broker en `localhost`, il doit donc tourner sur le master) :

```bash
cd FogWatch/correlator
GLOBAL_THRESHOLD=6 python3 correlator.py
```

**Sur chaque site** (remplacer `SITE_ID` par `A`, `B` ou `C`), le fog-agent :

```bash
cd FogWatch/fog-agent
sudo SITE_ID=B MQTT_BROKER=100.103.105.18 python3 agent.py
```

**Sur chaque site**, le response-agent :

```bash
cd FogWatch/response-agent
sudo SITE_ID=B MQTT_BROKER=100.103.105.18 BLOCK_SECONDS=60 \
     ALLOWLIST=100.103.105.18,100.75.234.57,100.78.123.31 python3 respond.py
```

`sudo` est nécessaire : le fog-agent lit `/var/log/suricata/eve.json` et le response-agent modifie nftables.

Pour observer tout le bus MQTT (sur le master) :

```bash
mosquitto_sub -h localhost -t 'fog/#' -v
```

## Lancer la démonstration

Depuis la **machine attaquante** :

```bash
git clone https://github.com/kammounimen/FogWatch.git
cd FogWatch/attack-scripts
python3 distributed_scan.py                    # 3 tentatives par site, 5 s entre deux sites
```

Options utiles : `--tentatives 2`, `--pause-sites 8`, `--ordre C,B,A`, `--window 30`. Le script avertit
si l'attaque dure trop longtemps par rapport à la fenêtre des agents.

**Résultat attendu**

1. Chaque fog-agent affiche des observations `"count": 3` avec `"local_alert": false` : aucun site ne
   détecte l'attaque seul.
2. Le corrélateur affiche `[DEBUG] <ip>: sites=[...], total=...`, puis `[ALERTE GLOBALE]` et un
   `[BLOCAGE]` par site dès que le total atteint `GLOBAL_THRESHOLD` sur au moins `MIN_SITES` sites.
3. Chaque response-agent affiche `IP <ip> bloquée pour 60s sur le site X`.
4. Sur chaque site, `sudo nft list set inet fogwatch blocked` montre l'IP de l'attaquant.

Débloquer à la main : `sudo nft flush set inet fogwatch blocked`.

**Ligne de base (sites isolés)** : relancer le corrélateur avec `MODE=isolated`. Il affiche toujours ses
`[DEBUG]` mais ne déclenche jamais d'alerte : l'attaque passe inaperçue.

> **Important :** avec le seuil par défaut du corrélateur (`GLOBAL_THRESHOLD=10`), 3 tentatives sur 3
> sites (total 9) ne suffisent pas. Lancer le corrélateur avec `GLOBAL_THRESHOLD=6`, ou l'attaque avec
> `--tentatives 4`.

## Configuration

Toutes les valeurs se règlent par variables d'environnement.

**fog-agent** (`fog-agent/agent.py`), identiques sur les 3 sites :

| Variable | Défaut | Rôle |
|---|---|---|
| `SITE_ID` | `A` | Identifiant du site (A, B, C) |
| `MQTT_BROKER` | vide | IP du broker ; vide = affichage seulement, rien n'est publié |
| `WINDOW_SECONDS` | 30 | Fenêtre glissante de comptage par IP |
| `LOCAL_ALERT_THRESHOLD` | 5 | Tentatives qui déclenchent l'alerte locale (immédiate) |
| `REPORT_SECONDS` | 5 | Période des observations envoyées au corrélateur |
| `EVE_PATH` | `/var/log/suricata/eve.json` | Journal Suricata |

**Corrélateur** (`correlator/correlator.py`) :

| Variable | Défaut | Rôle |
|---|---|---|
| `MODE` | `collaborative` | `isolated` : aucune alerte globale (ligne de base) |
| `GLOBAL_THRESHOLD` | 10 | Total minimal de tentatives (tous sites confondus) |
| `MIN_SITES` | 2 | Nombre minimal de sites touchés |
| `STALE_SECONDS` | 15 | Un compte non rafraîchi depuis ce délai est oublié (3 × `REPORT_SECONDS`) |
| `BLOCK_TTL_SECONDS` | 300 | Durée annoncée du blocage, et délai avant une nouvelle alerte pour la même IP |

Le broker (`localhost`), la liste des sites (`A,B,C`) et l'allowlist sont fixés dans le code.

**response-agent** (`response-agent/respond.py`) :

| Variable | Défaut | Rôle |
|---|---|---|
| `SITE_ID` | `A` | Topic écouté : `fog/<SITE_ID>/block` |
| `MQTT_BROKER` | vide (obligatoire) | IP du broker, ajoutée d'office à l'allowlist |
| `ALLOWLIST` | vide | IP à ne **jamais** bloquer : master, sites, machine d'administration. **Jamais l'attaquant** |
| `BLOCK_SECONDS` | 300 | Durée réelle du blocage nftables |
| `DRY_RUN` | — | `DRY_RUN=1` affiche les commandes nft sans les exécuter |

Test du blocage sans MQTT : `sudo ALLOWLIST=... python3 respond.py --block 203.0.113.9`.

## Messages MQTT

| Topic | Émetteur | Contenu (exemple) |
|---|---|---|
| `fog/<site>/events` | fog-agent | `{"site_id":"B","src_ip":"100.1.2.3","type":"ssh_fail","count":3,"window_start":"...","window_end":"...","local_alert":false,"kind":"observation"}` |
| `fog/global/alerts` | corrélateur | `{"src_ip":"100.1.2.3","sites_touched":["A","B","C"],"total_count":9,"detected_at":"...","mode":"collaborative"}` |
| `fog/<site>/block` | corrélateur | `{"src_ip":"100.1.2.3","ttl_seconds":300}` |

`count` est le nombre de tentatives de l'IP **sur ce site pendant les `WINDOW_SECONDS` dernières
secondes**. Les fenêtres se recouvrent : le corrélateur **remplace** le compte de chaque site à chaque
message et n'additionne jamais deux messages d'un même site. `kind` vaut `local_alert` (alerte immédiate
au seuil) ou `observation` (rapport périodique ; un dernier `count: 0` est envoyé quand l'IP n'est plus vue).

## Déploiement K3s (expérimental)

Seul le fog-agent est conteneurisé, et le manifest ne couvre que le site A, sans MQTT (affichage seulement).

```bash
# Nœud serveur (master) puis nœuds agents (sites B et C)
curl -sfL https://get.k3s.io | sh -s - server --node-ip $(tailscale ip -4) --flannel-iface tailscale0
sudo cat /var/lib/rancher/k3s/server/node-token          # <TOKEN>, ne jamais le committer
curl -sfL https://get.k3s.io | K3S_URL=https://100.103.105.18:6443 K3S_TOKEN=<TOKEN> \
  sh -s - agent --node-ip $(tailscale ip -4) --flannel-iface tailscale0

# Étiquettes, image et déploiement
kubectl label node site-a site=A
docker build -t fog-agent:v1 fog-agent/
sudo docker save fog-agent:v1 | sudo k3s ctr images import -   # sur chaque nœud (imagePullPolicy: Never)
kubectl create namespace fogwatch
kubectl apply -f k8s/fog-agent-deployment.yaml
kubectl -n fogwatch get pods -o wide
kubectl -n fogwatch logs deploy/fog-agent-a -f
```

Pour publier sur MQTT depuis le conteneur, il faut d'abord ajouter `RUN pip install paho-mqtt` au
`Dockerfile`, puis la variable `MQTT_BROKER` dans le manifest ; sinon l'agent s'arrête au démarrage.

## Dépannage

| Symptôme | Cause probable / solution |
|---|---|
| Aucune alerte dans `eve.json` | Les règles vont dans `/var/lib/suricata/rules/`, pas dans `/etc/`. Vérifier `interface: tailscale0` et `HOME_NET` = IP Tailscale de la VM en `/32` (différente sur chaque site) |
| Un site compte 1 au lieu de 3 | `nmap -p 22,80` n'envoie qu'un SYN vers le port 22 : utiliser `distributed_scan.py` |
| Pas d'alerte globale | Total sous `GLOBAL_THRESHOLD` (voir la remarque de la démo), ou attaque trop lente par rapport à `WINDOW_SECONDS` / `STALE_SECONDS` |
| `ModuleNotFoundError: paho` avec `sudo` | Python lancé par `sudo` n'utilise pas les paquets `pip --user` : installer `python3-paho-mqtt` avec apt |
| Le fog-agent s'arrête au démarrage | Broker injoignable : tester `nc -zv 100.103.105.18 1883` |
| L'attaque n'est pas vue | L'attaquant est un des sites (un SSH vers soi-même ne passe pas par `tailscale0`) ou son IP est dans l'allowlist |
| Deux nœuds K3s se bloquent | Donner un hostname unique **avant** d'installer K3s ; ne pas activer Tailscale SSH |

## Limites connues

- **Corrélation par adresse IP** : un attaquant qui change d'IP échappe au système (perspective : corrélation par comportement).
- **Échelle de laboratoire** : une seule IP attaquante, un seul type d'attaque (tentatives SSH).
- **Broker unique** sur le master : s'il tombe, la corrélation s'arrête (les alertes locales continuent).
- **Ordres de blocage** publiés en QoS 1 mais reçus en QoS 0 par `respond.py` : un ordre peut se perdre si un site est déconnecté.
- **Suricata voit les paquets avant le pare-feu** : après blocage, les tentatives continuent d'être comptées.
- **Paramètres en dur** : broker, sites et allowlist du corrélateur ; IP des sites dans le script d'attaque.
- **Horloges** : garder les VMs synchronisées (`chrony`).
- Les seuils sont des choix d'ingénierie, pas des valeurs tirées de la littérature.

## Structure du dépôt

```
attack-scripts/   distributed_scan.py        attaque distribuée discrète
correlator/       correlator.py              corrélation et ordres de blocage
detection/        local.rules                règles Suricata (SID 9000001, 9000002)
                  install-suricata.sh        configuration de Suricata sur un site
fog-agent/        agent.py, Dockerfile       comptage par fenêtre glissante, publication MQTT
k8s/              fog-agent-deployment.yaml  Deployment K3s du fog-agent (site A)
response-agent/   respond.py                 blocage nftables (table fogwatch)
                  setup-nft.sh               ancienne préparation nftables, plus nécessaire
README.md
```

Règle d'or : aucun réglage manuel durable sur une VM. Tout passe par Git (règles, manifests,
paramètres) pour que les 3 sites restent identiques. Ne **jamais** committer le token K3s ni les logs.

## Références

- Vasilomanolakis, Karuppayah, Mühlhäuser, Fischer. *Taxonomy and Survey of Collaborative Intrusion Detection*. ACM Computing Surveys 47(4), 2015. DOI 10.1145/2716260
- Javed, Paxson. *Detecting Stealthy, Distributed SSH Brute-Forcing*. ACM CCS 2013
- Jung, Paxson, Berger, Balakrishnan. *Fast Portscan Detection Using Sequential Hypothesis Testing*. IEEE S&P 2004. DOI 10.1109/SECPRI.2004.1301325

## Équipe

Projet étudiant réalisé par :

- Emna Kaaniche
- Imen Kammoun
- Mariem Kbaier
