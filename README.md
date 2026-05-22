# VCDB Attack Pattern Ontology

> Enrichissement ontologique de la VERIS Community Database par dérivation automatique de règles d'inférence SWRL à partir d'un minage FP-Growth.
> Ontology enrichment of the VERIS Community Database via automated derivation of SWRL inference rules from FP-Growth mining.

---

## English version

### What this project does

This project transforms statistical association rules discovered by **FP-Growth** on the **VERIS Community Database (VCDB)** into formal **OWL/SWRL inference rules** that can be loaded into Protégé and executed by a description-logic reasoner (HermiT, Pellet). The result is an autonomous ontology that, given a set of VERIS actions observed on a security incident, automatically infers the most likely **attack pattern(s)** the incident belongs to.

### Pipeline at a glance

```
VCDB (raw JSON incidents)
    ↓ [colleague's work — FP-Growth pipeline]
Analyse_VCDB_v2.xlsx
    (656 association rules clustered into 60 attack scenarios)
    ↓ [this repository — semantic enrichment]
ontology_projet_final.owl
    (TBox + ABox + 60 AttackPattern subclasses + 96 SWRL rules + 120 test individuals)
    ↓ [Protégé + HermiT reasoner]
hasAttackPattern inferences on any incident
```

### Repository content

| File | Description |
|---|---|
| `ontology_projet_final.owl` | Final autonomous OWL/XML ontology — load directly in Protégé |
| `Analyse_VCDB_v2.xlsx` | FP-Growth output from the upstream pipeline (656 rules, 60 clusters) |
| `tableau_labels.csv` | Cluster ID → semantic kill-chain label mapping (60 rows) |
| `script_automatisation_ontolo_owl_xml.py` | Python script that produces the OWL file from the Excel |

### Key results

- **60** attack pattern subclasses (one per FP-Growth cluster)
- **96** SWRL rules (variant duplicates for ambiguous VERIS labels like "Backdoor")
- **14 254** VCDB incidents covered
- Mean lift = **22.95**, max lift = **49.27**
- Validated in Protégé / HermiT on a sample of 3 clusters

### How to reproduce

1. Clone the repository
2. Install dependencies: `pip install pandas openpyxl`
3. Run: `python script_automatisation_ontolo_owl_xml.py`
4. The script reads `Analyse_VCDB_v2.xlsx` and produces `ontology_projet_final.owl`
5. Open the OWL file in **Protégé 5.6+**
6. Window → Tabs → enable **SWRLTab**
7. Reasoner → **HermiT** → Start reasoner
8. Entities → Individuals → pick `test_cluster_X_positive` → verify `hasAttackPattern` is inferred (yellow)

### Methodological contribution

Every SWRL rule carries its VCDB provenance as OWL annotations (`rdfs:comment`): the lift, the number of incidents the rule covers, the source scenario, the cluster ID. An evaluator can therefore trace any inference back to the exact subset of incidents that justify it. This is what differentiates the approach from manually authored ATT&CK ontologies.

---

## Version française

### Ce que fait ce projet

Ce projet transforme les règles d'association statistiques découvertes par **FP-Growth** sur la **VERIS Community Database (VCDB)** en **règles d'inférence OWL/SWRL** formelles, chargeables dans Protégé et exécutables par un raisonneur en logique de description (HermiT, Pellet). Le résultat est une ontologie autoporteuse qui, à partir d'un ensemble d'actions VERIS observées sur un incident, infère automatiquement le ou les **patrons d'attaque** auxquels l'incident appartient.

### Vue d'ensemble du pipeline

```
VCDB (incidents JSON bruts)
    ↓ [travail du binôme — pipeline FP-Growth]
Analyse_VCDB_v2.xlsx
    (656 règles d'association regroupées en 60 scénarios d'attaque)
    ↓ [ce dépôt — enrichissement sémantique]
ontology_projet_final.owl
    (TBox + ABox + 60 sous-classes AttackPattern + 96 règles SWRL + 120 tests)
    ↓ [Protégé + raisonneur HermiT]
Inférences hasAttackPattern sur tout incident
```

### Contenu du dépôt

| Fichier | Description |
|---|---|
| `ontology_projet_final.owl` | Ontologie OWL/XML autonome finale — à charger directement dans Protégé |
| `Analyse_VCDB_v2.xlsx` | Sortie FP-Growth du pipeline amont (656 règles, 60 clusters) |
| `tableau_labels.csv` | Correspondance ID cluster → label sémantique kill-chain (60 lignes) |
| `script_automatisation_ontolo_owl_xml.py` | Script Python qui produit le fichier OWL à partir de l'Excel |

### Résultats clés

- **60** sous-classes de patrons d'attaque (une par cluster FP-Growth)
- **96** règles SWRL (doublons-variantes pour les libellés VERIS ambigus comme "Backdoor")
- **14 254** incidents VCDB couverts
- Lift moyen = **22,95**, lift max = **49,27**
- Validé dans Protégé / HermiT sur un échantillon de 3 clusters

### Comment reproduire

1. Cloner le dépôt
2. Installer les dépendances : `pip install pandas openpyxl`
3. Exécuter : `python script_automatisation_ontolo_owl_xml.py`
4. Le script lit `Analyse_VCDB_v2.xlsx` et produit `ontology_projet_final.owl`
5. Ouvrir le fichier OWL dans **Protégé 5.6+**
6. Window → Tabs → activer **SWRLTab**
7. Reasoner → **HermiT** → Start reasoner
8. Entities → Individuals → choisir `test_cluster_X_positive` → vérifier que `hasAttackPattern` est inférée (en jaune)

### Apport méthodologique

Chaque règle SWRL porte sa provenance VCDB dans ses annotations OWL (`rdfs:comment`) : le lift, le nombre d'incidents couverts, le scénario source, l'ID de cluster. Un évaluateur peut donc remonter de toute inférence jusqu'au sous-ensemble exact d'incidents qui la justifient. C'est ce qui différencie cette approche des ontologies ATT&CK rédigées manuellement.

### Architecture de l'ontologie

Sur la base de la TBox existante (classes `Incident`, `Action`, `Technique` + chaîne de propriétés `involvesTechnique`), le script ajoute :

- Une classe `bridge:AttackPattern` (parente de tous les scénarios)
- Une propriété `bridge:hasAttackPattern` (peuplée uniquement par les règles SWRL)
- 60 sous-classes nommées sémantiquement (ex. `PersistC2RansomPattern_0`, `ExploitPersistC2Pattern_7`)
- 96 règles SWRL avec annotations de provenance complètes
- 120 incidents de test (60 positifs + 60 négatifs) pour la validation Protégé

### Stratégie de nommage des clusters

Les labels sémantiques sont produits par catégorisation kill-chain des actions VERIS :

| Action VERIS | Préfixe kill-chain | Phase ATT&CK |
|---|---|---|
| Phishing | Phish | Initial Access |
| Exploit vuln | Exploit | Initial Access |
| Backdoor | Persist | Persistence |
| Backdoor or C2 / C2 | C2 | Command & Control |
| Downloader | Stage | Execution |
| Capture stored data | Collect | Collection |
| Ransomware | Ransom | Impact |
| Tampering | Tamper | Impact |
| Theft | Theft | Impact |
| Use of stolen creds | CredAbuse | Credential Access |
| Disabled controls | DefEvade | Defense Evasion |

Les préfixes sont concaténés dans l'ordre kill-chain puis suffixés de l'ID cluster pour garantir l'unicité.

### Limites actuelles

- L'Excel d'entrée ne contient pas les colonnes `support` et `confidence` : le filtre méthodologique complet (`lift >= 2.0 AND confidence >= 0.50 AND support >= 0.03`) ne peut pas être appliqué intégralement. Seul le seuil de lift est garanti.
- La ABox est échantillon (10 incidents) ; le chargement de la VCDB complète reste à faire.
- Les labels sémantiques sont automatiques, sans revue d'expert cybersécurité.
- Les règles sont au niveau VERIS uniquement, pas au niveau tactique ATT&CK.

### Crédits

- **Pipeline FP-Growth amont** : travail du binôme (voir `Analyse_VCDB_v2.xlsx`)
- **Enrichissement sémantique et règles SWRL** : ce dépôt
- **Méthodologie de référence** : document `Methodology.docx` fourni en début de projet

---

## License

Project developed for academic purposes — academic use permitted with citation.
