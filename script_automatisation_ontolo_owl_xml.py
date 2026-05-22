#!/usr/bin/env python3
"""
generate_owl_xml.py
====================
Genere attack-patterns-all-clusters-FIXED.owl avec :
- Labels SEMANTIQUES (PhishPersistC2RansomPattern_0, ...) au lieu de noms mecaniques
- Regles SWRL en format inline parseType="Collection" (compatible SWRLAPI)
- Punning OWL 2 (classe + individu nomme)
- Annotations de provenance VCDB sur chaque regle
"""
from pathlib import Path
import pandas as pd
from itertools import product
from xml.sax.saxutils import escape
import re

HERE  = Path(__file__).parent
EXCEL = Path('/sessions/tender-sharp-dijkstra/mnt/uploads/Analyse_VCDB_v2.xlsx')
ABOX  = HERE / 'abox-mini.ttl'
OUT   = HERE / 'attack-patterns-all-clusters-FIXED.owl'

URI_RULES   = "http://example.org/rules#"
URI_BRIDGE  = "http://example.org/bridge#"
URI_VERIS   = "http://example.org/veris#"
URI_VCDB    = "http://example.org/vcdb#"
URI_MITRE   = "http://example.org/mitre#"

VERIS_MAPPING = {
    'Backdoor':             ['action_malware_variety_Backdoor', 'action_hacking_variety_Backdoor'],
    'Backdoor or C2':       ['action_malware_variety_Backdoor_or_C2'],
    'C2':                   ['action_malware_variety_C2'],
    'Capture stored data':  ['action_malware_variety_Capture_stored_data'],
    'Disabled controls':    ['action_malware_variety_Disable_controls'],
    'Downloader':           ['action_malware_variety_Downloader'],
    'Exploit vuln':         ['action_hacking_variety_Exploit_vuln'],
    'Phishing':             ['action_social_variety_Phishing'],
    'Ransomware':           ['action_malware_variety_Ransomware'],
    'Tampering':            ['action_misuse_variety_Tampering', 'action_physical_variety_Tampering'],
    'Theft':                ['action_physical_variety_Theft'],
    'Use of stolen creds':  ['action_hacking_variety_Use_of_stolen_creds'],
}

# Categorisation des libelles VERIS par phase d'attaque (kill-chain)
PHASE = {
    'Phishing':            'Phish',
    'Exploit vuln':        'Exploit',
    'Backdoor':            'Persist',
    'Backdoor or C2':      'C2',
    'C2':                  'C2',
    'Downloader':          'Stage',
    'Capture stored data': 'Collect',
    'Ransomware':          'Ransom',
    'Tampering':           'Tamper',
    'Theft':               'Theft',
    'Use of stolen creds': 'CredAbuse',
    'Disabled controls':   'DefEvade',
}

KILLCHAIN_ORDER = ['Phishing', 'Exploit vuln', 'Backdoor', 'Backdoor or C2', 'C2',
                   'Downloader', 'Capture stored data', 'Ransomware', 'Tampering',
                   'Theft', 'Use of stolen creds', 'Disabled controls']

def semantic_label(cid, actions):
    """Cluster_N -> PhishPersistC2RansomPattern_N (suffixe ID pour unicite)."""
    phases = []
    seen = set()
    for a in KILLCHAIN_ORDER:
        if a in actions and PHASE[a] not in seen:
            phases.append(PHASE[a])
            seen.add(PHASE[a])
    return ''.join(phases) + f'Pattern_{cid}'

def human_label(cid, actions):
    """Pour rdfs:label : version lisible avec espaces."""
    phases = []
    seen = set()
    for a in KILLCHAIN_ORDER:
        if a in actions and PHASE[a] not in seen:
            phases.append(PHASE[a])
            seen.add(PHASE[a])
    return ' '.join(phases) + f' Pattern (cluster {cid})'

# Lecture Excel
df = pd.read_excel(EXCEL)
clusters = {}
for cid, grp in df.groupby('ID_GROUPE'):
    actions = set()
    for col in ['ANTÉCÉDENTS', 'CONSÉQUENTS']:
        for v in grp[col]:
            for lab in v.split(','):
                actions.add(lab.strip())
    clusters[cid] = {
        'scenario':     grp['SCÉNARIO_TYPE'].iloc[0],
        'nb_incidents': int(grp['NB_INCIDENTS'].iloc[0]),
        'lift_min':     float(grp['lift'].min()),
        'lift_max':     float(grp['lift'].max()),
        'lift_mean':    float(grp['lift'].mean()),
        'n_rules':      len(grp),
        'actions':      sorted(actions),
        'mitre_ids':    grp['MITRE_ID'].iloc[0],
    }

# Lecture ABox
abox_text = ABOX.read_text(encoding='utf-8')
techniques = set()
actions_in_abox = set()
for line in abox_text.splitlines():
    m = re.match(r'mitre:(\S+) a mitre:Technique', line)
    if m: techniques.add(m.group(1))
    m = re.match(r'veris:(\S+) a veris:Action', line)
    if m: actions_in_abox.add(m.group(1))

action_techniques = {}
for m in re.finditer(r'veris:(\S+) a veris:Action \;\s+bridge:relatesToTechnique\s+([^.]+)\.', abox_text):
    act = m.group(1)
    techs = [t.strip().replace('mitre:', '') for t in m.group(2).split(',')]
    action_techniques[act] = techs

incident_actions = {}
for m in re.finditer(r'vcdb:(incident_\S+) a veris:Incident \;\s+bridge:hasAction\s+([^.]+)\.', abox_text):
    inc = m.group(1)
    acts = [a.strip().replace('veris:', '') for a in m.group(2).split(',')]
    incident_actions[inc] = acts

print(f"Generation OWL/XML semantique : {len(clusters)} clusters")

xml_parts = []
xml_parts.append("""<?xml version="1.0"?>
<rdf:RDF xmlns="http://example.org/rules#"
     xml:base="http://example.org/rules"
     xmlns:rules="http://example.org/rules#"
     xmlns:bridge="http://example.org/bridge#"
     xmlns:mitre="http://example.org/mitre#"
     xmlns:veris="http://example.org/veris#"
     xmlns:vcdb="http://example.org/vcdb#"
     xmlns:owl="http://www.w3.org/2002/07/owl#"
     xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
     xmlns:rdfs="http://www.w3.org/2000/01/rdf-schema#"
     xmlns:xsd="http://www.w3.org/2001/XMLSchema#"
     xmlns:swrl="http://www.w3.org/2003/11/swrl#"
     xmlns:swrlb="http://www.w3.org/2003/11/swrlb#"
     xmlns:swrla="http://swrl.stanford.edu/ontologies/3.3/swrla.owl#">

<owl:Ontology rdf:about="http://example.org/mitre-veris-vcdb/full">
    <rdfs:label>VCDB Attack Patterns Ontology (60 clusters, semantic labels)</rdfs:label>
    <rdfs:comment>Ontologie autonome : TBox + ABox + 96 regles SWRL derivees par FP-Growth. Labels semantiques inspires du kill-chain ATT&amp;CK.</rdfs:comment>
</owl:Ontology>

<!-- ===== TBox ===== -->
<owl:Class rdf:about="http://example.org/mitre#Technique"/>
<owl:Class rdf:about="http://example.org/veris#Action"/>
<owl:Class rdf:about="http://example.org/veris#Incident"/>

<owl:ObjectProperty rdf:about="http://example.org/bridge#hasAction">
    <rdfs:domain rdf:resource="http://example.org/veris#Incident"/>
    <rdfs:range  rdf:resource="http://example.org/veris#Action"/>
</owl:ObjectProperty>
<owl:ObjectProperty rdf:about="http://example.org/bridge#relatesToTechnique">
    <rdfs:domain rdf:resource="http://example.org/veris#Action"/>
    <rdfs:range  rdf:resource="http://example.org/mitre#Technique"/>
</owl:ObjectProperty>
<owl:ObjectProperty rdf:about="http://example.org/bridge#involvesTechnique">
    <rdfs:domain rdf:resource="http://example.org/veris#Incident"/>
    <rdfs:range  rdf:resource="http://example.org/mitre#Technique"/>
    <owl:propertyChainAxiom rdf:parseType="Collection">
        <owl:ObjectProperty rdf:about="http://example.org/bridge#hasAction"/>
        <owl:ObjectProperty rdf:about="http://example.org/bridge#relatesToTechnique"/>
    </owl:propertyChainAxiom>
</owl:ObjectProperty>

<owl:Class rdf:about="http://example.org/bridge#AttackPattern">
    <rdfs:label>AttackPattern</rdfs:label>
    <rdfs:comment>Scenario d'attaque infere par regles SWRL.</rdfs:comment>
</owl:Class>
<owl:ObjectProperty rdf:about="http://example.org/bridge#hasAttackPattern">
    <rdfs:domain rdf:resource="http://example.org/veris#Incident"/>
    <rdfs:range  rdf:resource="http://example.org/bridge#AttackPattern"/>
</owl:ObjectProperty>
<swrl:Variable rdf:about="http://example.org/rules#var_i"/>
""")

# ABox
xml_parts.append("\n<!-- ===== ABox : techniques MITRE ===== -->\n")
for t in sorted(techniques):
    xml_parts.append(f'<owl:NamedIndividual rdf:about="{URI_MITRE}{t}"><rdf:type rdf:resource="{URI_MITRE}Technique"/></owl:NamedIndividual>\n')

xml_parts.append("\n<!-- ===== ABox : actions VERIS ===== -->\n")
for act in sorted(actions_in_abox):
    xml_parts.append(f'<owl:NamedIndividual rdf:about="{URI_VERIS}{act}">\n')
    xml_parts.append(f'    <rdf:type rdf:resource="{URI_VERIS}Action"/>\n')
    if act in action_techniques:
        for tech in action_techniques[act]:
            xml_parts.append(f'    <bridge:relatesToTechnique rdf:resource="{URI_MITRE}{tech}"/>\n')
    xml_parts.append(f'</owl:NamedIndividual>\n')

xml_parts.append("\n<!-- ===== ABox : incidents originaux ===== -->\n")
for inc, acts in incident_actions.items():
    xml_parts.append(f'<owl:NamedIndividual rdf:about="{URI_VCDB}{inc}">\n')
    xml_parts.append(f'    <rdf:type rdf:resource="{URI_VERIS}Incident"/>\n')
    for a in acts:
        xml_parts.append(f'    <bridge:hasAction rdf:resource="{URI_VERIS}{a}"/>\n')
    xml_parts.append(f'</owl:NamedIndividual>\n')

# AttackPattern subclasses + SWRL rules
xml_parts.append("\n<!-- ===== AttackPattern sub-classes (labels semantiques) + regles SWRL ===== -->\n")
rule_count = 0
for cid in sorted(clusters):
    info = clusters[cid]
    cname = semantic_label(cid, info['actions'])
    cuse = f"{URI_RULES}{cname}"
    hlabel = human_label(cid, info['actions'])
    comment = f"Cluster {cid}. NB_INCIDENTS={info['nb_incidents']}. Lift moyen={info['lift_mean']:.2f} (min {info['lift_min']:.2f}, max {info['lift_max']:.2f}). Nb regles d'association source={info['n_rules']}. Actions VERIS={', '.join(info['actions'])}. SCENARIO_TYPE original={info['scenario']}."

    xml_parts.append(f'\n<owl:Class rdf:about="{cuse}">\n')
    xml_parts.append(f'    <rdfs:subClassOf rdf:resource="{URI_BRIDGE}AttackPattern"/>\n')
    xml_parts.append(f'    <rdfs:label>{escape(hlabel)}</rdfs:label>\n')
    xml_parts.append(f'    <rdfs:comment>{escape(comment)}</rdfs:comment>\n')
    xml_parts.append(f'</owl:Class>\n')
    xml_parts.append(f'<owl:NamedIndividual rdf:about="{cuse}"><rdf:type rdf:resource="{URI_BRIDGE}AttackPattern"/></owl:NamedIndividual>\n')

    variant_lists = [VERIS_MAPPING[a] for a in info['actions']]
    combos = list(product(*variant_lists))

    for combo_idx, combo in enumerate(combos):
        rname = f"Rule_{cname}_v{combo_idx}" if len(combos) > 1 else f"Rule_{cname}"
        body_atoms = []
        for act in combo:
            body_atoms.append(f"""        <swrl:IndividualPropertyAtom>
            <swrl:propertyPredicate rdf:resource="{URI_BRIDGE}hasAction"/>
            <swrl:argument1 rdf:resource="{URI_RULES}var_i"/>
            <swrl:argument2 rdf:resource="{URI_VERIS}{act}"/>
        </swrl:IndividualPropertyAtom>""")
        rule_comment = f"Cluster {cid} - variante {combo_idx+1}/{len(combos)}. Provenance: lift moyen {info['lift_mean']:.2f}, NB_INCIDENTS={info['nb_incidents']}. Actions VERIS: {', '.join(combo)}."

        xml_parts.append(f'''<swrl:Imp rdf:about="{URI_RULES}{rname}">
    <rdfs:label>{escape(rname)}</rdfs:label>
    <rdfs:comment>{escape(rule_comment)}</rdfs:comment>
    <swrla:isRuleEnabled rdf:datatype="http://www.w3.org/2001/XMLSchema#boolean">true</swrla:isRuleEnabled>
    <swrl:body rdf:parseType="Collection">
{chr(10).join(body_atoms)}
    </swrl:body>
    <swrl:head rdf:parseType="Collection">
        <swrl:IndividualPropertyAtom>
            <swrl:propertyPredicate rdf:resource="{URI_BRIDGE}hasAttackPattern"/>
            <swrl:argument1 rdf:resource="{URI_RULES}var_i"/>
            <swrl:argument2 rdf:resource="{cuse}"/>
        </swrl:IndividualPropertyAtom>
    </swrl:head>
</swrl:Imp>
''')
        rule_count += 1

    # Tests
    first_combo = combos[0]
    xml_parts.append(f'<owl:NamedIndividual rdf:about="{URI_VCDB}test_cluster_{cid}_positive">\n')
    xml_parts.append(f'    <rdf:type rdf:resource="{URI_VERIS}Incident"/>\n')
    xml_parts.append(f'    <rdfs:label>TEST POSITIF cluster {cid} ({hlabel})</rdfs:label>\n')
    for a in first_combo:
        xml_parts.append(f'    <bridge:hasAction rdf:resource="{URI_VERIS}{a}"/>\n')
    xml_parts.append(f'</owl:NamedIndividual>\n')

    if len(first_combo) > 1:
        xml_parts.append(f'<owl:NamedIndividual rdf:about="{URI_VCDB}test_cluster_{cid}_negative">\n')
        xml_parts.append(f'    <rdf:type rdf:resource="{URI_VERIS}Incident"/>\n')
        xml_parts.append(f'    <rdfs:label>TEST NEGATIF cluster {cid} ({hlabel})</rdfs:label>\n')
        for a in first_combo[:-1]:
            xml_parts.append(f'    <bridge:hasAction rdf:resource="{URI_VERIS}{a}"/>\n')
        xml_parts.append(f'</owl:NamedIndividual>\n')

xml_parts.append("\n</rdf:RDF>\n")
OUT.write_text(''.join(xml_parts), encoding='utf-8')
print(f"[OK] Ecrit : {OUT}")
print(f"  {rule_count} regles SWRL avec labels semantiques")
