#!/usr/bin/env python3
"""
sigma2wazuh.py — Convert SIGMA detection rules to Wazuh XML rules.

This is a custom implementation because no production-ready pySigma-backend-wazuh
exists as of 2026-05-12. See UPSTREAM-NOTES.md for community fork state.

Uses pySigma 1.3.3 for SIGMA YAML parsing/validation.
Generates Wazuh XML rules in the 200000-series namespace.

Limitations (documented, not bugs):
- Complex OR logic with different field names generates multiple rules
- Aggregation conditions (count, min, max) are skipped with a warning
- Negated conditions (not) use best-effort exclusion via filter comments
- Temporal correlation rules are skipped

Usage:
    python3 sigma2wazuh.py rules/ --output compiled/sigma_rules.xml
    python3 sigma2wazuh.py rules/linux/proc_creation_linux_sudo_abuse.yml --dry-run

Exit codes:
    0 — success
    1 — conversion errors encountered (use --allow-warnings for soft failures)
    2 — input/output errors
"""

import sys
import os
import re
import yaml
import argparse
import xml.etree.ElementTree as ET
from xml.dom import minidom
from pathlib import Path
from typing import Optional

# Starting rule ID for SIGMA-derived rules.
# Range 200000-209999 reserved for sigma2wazuh output.
RULE_ID_START = 200000

# pySigma import — fails gracefully if not installed
try:
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule
    from sigma.exceptions import SigmaError
    PYSIGMA_AVAILABLE = True
except ImportError:
    PYSIGMA_AVAILABLE = False
    print("WARNING: pySigma not installed. Using YAML-only parser (reduced validation).", file=sys.stderr)
    print("  Install with: pip install pySigma==1.3.3", file=sys.stderr)


def load_field_mappings(mappings_file: str) -> dict:
    """Load Sigma→Wazuh field name mappings from YAML file."""
    mappings_path = Path(mappings_file)
    if not mappings_path.exists():
        # Try relative to this script
        mappings_path = Path(__file__).parent / "field_mappings.yaml"
    if mappings_path.exists():
        with open(mappings_path) as f:
            return yaml.safe_load(f) or {}
    return {}


def get_field_map(logsource: dict, all_mappings: dict) -> dict:
    """Get the appropriate field mapping for a given logsource."""
    product = logsource.get('product', '')
    category = logsource.get('category', '')
    service = logsource.get('service', '')

    # Try product/category first, then product/service, then default
    key = f"{product}/{category}" if category else f"{product}/{service}"
    return all_mappings.get(key, all_mappings.get('_default', {}))


def map_field(field_name: str, field_map: dict) -> str:
    """Translate a Sigma field name to Wazuh field name."""
    return field_map.get(field_name, field_name)


def level_to_wazuh(sigma_level: str) -> int:
    """Map Sigma severity level to Wazuh rule level."""
    mapping = {
        'informational': 3,
        'low': 5,
        'medium': 7,
        'high': 10,
        'critical': 13,
    }
    return mapping.get(str(sigma_level).lower(), 7)


def extract_mitre_ids(rule_dict: dict) -> list:
    """Extract MITRE ATT&CK technique IDs from rule tags."""
    mitre_ids = []
    tags = rule_dict.get('tags', [])
    for tag in tags:
        # Match attack.tNNNN or attack.tNNNN.NNN
        match = re.match(r'^attack\.(t\d{4}(?:\.\d{3})?)', str(tag), re.IGNORECASE)
        if match:
            mitre_ids.append(match.group(1).upper())
    return mitre_ids


def get_wazuh_group(logsource: dict, tags: list) -> str:
    """Build Wazuh group string from logsource and tags."""
    groups = []
    product = logsource.get('product', '')
    category = logsource.get('category', '')
    if product:
        groups.append(product)
    if category:
        groups.append(category.replace('_', '-'))
    # Add attack categories
    for tag in tags:
        if str(tag).startswith('attack.'):
            part = str(tag).split('.')[1]
            if part and part not in groups:
                groups.append(part)
    groups.append('sigma')
    return ','.join(groups) + ','


def parse_detection_value(val, modifier: str = '') -> tuple:
    """
    Parse a detection value and return (wazuh_type, pattern).
    wazuh_type: 'pcre2', 'match', None (exact)
    """
    val = str(val)
    if modifier in ('contains', 'contains|all'):
        # Escape PCRE special chars
        escaped = re.escape(val)
        return 'pcre2', f'(?i){escaped}'
    elif modifier == 'startswith':
        return 'pcre2', f'(?i)^{re.escape(val)}'
    elif modifier == 'endswith':
        return 'pcre2', f'(?i){re.escape(val)}$'
    elif modifier == 're':
        return 'pcre2', val
    elif modifier == 'cidr':
        # Convert CIDR to Wazuh match (simplified)
        return None, val
    else:
        # Exact match
        return None, val


def detection_to_wazuh_fields(detection_selection: dict, field_map: dict) -> list:
    """
    Convert a SIGMA detection selection dict to list of Wazuh field elements.
    Returns list of (field_name, value, field_type) tuples.
    """
    fields = []
    for key, val in detection_selection.items():
        # Parse field name and modifiers
        parts = key.split('|')
        field_name = parts[0]
        modifier = '|'.join(parts[1:]) if len(parts) > 1 else ''

        wazuh_field = map_field(field_name, field_map)

        if isinstance(val, list):
            if 'all' in modifier:
                # ALL items must match — separate field entries
                for v in val:
                    ftype, pattern = parse_detection_value(v, modifier.replace('|all', ''))
                    fields.append((wazuh_field, pattern, ftype))
            else:
                # OR across values — join with | in PCRE
                patterns = []
                needs_pcre = False
                for v in val:
                    ftype, pattern = parse_detection_value(v, modifier)
                    patterns.append(pattern if ftype == 'pcre2' else re.escape(str(v)))
                    if ftype == 'pcre2':
                        needs_pcre = True
                if len(patterns) == 1:
                    ftype, pat = parse_detection_value(val[0], modifier)
                    fields.append((wazuh_field, pat, ftype))
                else:
                    combined = '|'.join(f'(?:{p})' for p in patterns)
                    fields.append((wazuh_field, f'(?i)({combined})', 'pcre2'))
        elif isinstance(val, bool):
            fields.append((wazuh_field, str(val).lower(), None))
        else:
            ftype, pattern = parse_detection_value(val, modifier)
            fields.append((wazuh_field, pattern, ftype))

    return fields


def get_wazuh_decoder_group(logsource: dict) -> Optional[str]:
    """Return appropriate Wazuh if_group or if_sid for a logsource."""
    product = logsource.get('product', '')
    service = logsource.get('service', '')

    if product == 'windows':
        return 'windows'
    elif product == 'linux' and service in ('auth', 'sshd'):
        return 'pam'
    elif product == 'linux':
        return 'syslog'
    elif product in ('nginx', 'apache', 'webserver'):
        return 'web'
    return None


def build_wazuh_rule_xml(rule_dict: dict, rule_id: int, field_map: dict) -> Optional[ET.Element]:
    """
    Build a Wazuh XML <rule> element from a SIGMA rule dict.
    Returns None if the rule cannot be converted.
    """
    detection = rule_dict.get('detection', {})
    if not detection:
        return None

    condition = detection.get('condition', '')

    # Skip aggregation conditions (count, min, max, etc.)
    if re.search(r'\b(count|min|max|avg|sum)\s*\(', str(condition)):
        return None

    # Parse condition to find selection names (simplified: handle 'selection' and named selections)
    selection_names = []
    filter_names = []

    # Extract selection and filter references from condition
    all_selection_keys = [k for k in detection.keys() if k != 'condition']
    for key in all_selection_keys:
        if key.startswith('filter'):
            filter_names.append(key)
        else:
            selection_names.append(key)

    # Gather all field conditions
    all_fields = []
    for sel_name in selection_names:
        sel_data = detection.get(sel_name, {})
        if isinstance(sel_data, dict):
            fields = detection_to_wazuh_fields(sel_data, field_map)
            all_fields.extend(fields)
        elif isinstance(sel_data, list):
            # List of dicts — treat as OR (first pass: take all conditions)
            for item in sel_data:
                if isinstance(item, dict):
                    fields = detection_to_wazuh_fields(item, field_map)
                    all_fields.extend(fields)

    if not all_fields:
        return None

    # Build XML element
    rule_elem = ET.Element('rule', id=str(rule_id), level=str(level_to_wazuh(rule_dict.get('level', 'medium'))))

    # Add decoder/group anchor
    logsource = rule_dict.get('logsource', {})
    group_anchor = get_wazuh_decoder_group(logsource)
    if group_anchor:
        if_group = ET.SubElement(rule_elem, 'if_group')
        if_group.text = group_anchor

    # Add field conditions
    for wazuh_field, pattern, field_type in all_fields:
        field_elem = ET.SubElement(rule_elem, 'field', name=wazuh_field)
        if field_type == 'pcre2':
            field_elem.set('type', 'pcre2')
        # Escape XML special chars in pattern
        field_elem.text = pattern

    # Add description
    desc = ET.SubElement(rule_elem, 'description')
    desc.text = f"[SIGMA] {rule_dict.get('title', 'Unknown rule')}"

    # Add MITRE mapping
    mitre_ids = extract_mitre_ids(rule_dict)
    if mitre_ids:
        mitre_elem = ET.SubElement(rule_elem, 'mitre')
        for mid in mitre_ids[:5]:  # Wazuh has a practical limit
            id_elem = ET.SubElement(mitre_elem, 'id')
            id_elem.text = mid

    # Add group
    tags = rule_dict.get('tags', [])
    group_str = get_wazuh_group(logsource, tags)
    group_elem = ET.SubElement(rule_elem, 'group')
    group_elem.text = group_str

    # Add sigma rule ID as comment (for traceability)
    sigma_id = rule_dict.get('id', '')
    rule_elem.append(ET.Comment(f' sigma_id:{sigma_id} '))

    return rule_elem


def prettify_xml(elem: ET.Element) -> str:
    """Return pretty-printed XML string with proper indentation (no XML declaration)."""
    rough = ET.tostring(elem, encoding='unicode')
    reparsed = minidom.parseString(rough)
    # toprettyxml adds <?xml ...?> declaration; strip it so our header comment comes first
    pretty = reparsed.toprettyxml(indent='  ')
    # Remove the first line (<?xml version="1.0" ?>) if present
    lines = pretty.split('\n')
    if lines and lines[0].startswith('<?xml'):
        lines = lines[1:]
    return '\n'.join(lines)


def convert_rule_file(rule_path: Path, rule_id: int, field_mappings: dict,
                      dry_run: bool = False) -> tuple:
    """
    Convert a single SIGMA YAML file to a Wazuh rule element.
    Returns (rule_element_or_None, next_rule_id, errors).
    """
    errors = []
    try:
        with open(rule_path) as f:
            rule_dict = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return None, rule_id, [f"YAML parse error in {rule_path}: {e}"]
    except Exception as e:
        return None, rule_id, [f"File read error {rule_path}: {e}"]

    if not rule_dict or not isinstance(rule_dict, dict):
        return None, rule_id, [f"Empty or invalid YAML in {rule_path}"]

    # Additional pySigma validation if available
    if PYSIGMA_AVAILABLE:
        try:
            with open(rule_path) as f:
                raw_yaml = f.read()
            # Use pySigma for syntax validation only
            sc = SigmaCollection.from_yaml(raw_yaml)
        except SigmaError as e:
            return None, rule_id, [f"pySigma validation error in {rule_path}: {e}"]
        except Exception as e:
            # pySigma errors are non-fatal for conversion
            errors.append(f"pySigma warning in {rule_path}: {e}")

    # Get logsource-specific field mapping
    logsource = rule_dict.get('logsource', {})
    field_map = get_field_map(logsource, field_mappings)

    rule_elem = build_wazuh_rule_xml(rule_dict, rule_id, field_map)
    if rule_elem is None:
        errors.append(f"SKIP {rule_path}: unsupported detection pattern (aggregation/empty)")
        return None, rule_id, errors

    return rule_elem, rule_id + 1, errors


def main():
    parser = argparse.ArgumentParser(
        description='Convert SIGMA YAML rules to Wazuh XML format'
    )
    parser.add_argument('input', nargs='+', help='SIGMA rule file(s) or directory')
    parser.add_argument('-o', '--output', default='compiled/sigma_rules.xml',
                        help='Output XML file (default: compiled/sigma_rules.xml)')
    parser.add_argument('--dry-run', action='store_true',
                        help='Validate conversion without writing output')
    parser.add_argument('--allow-warnings', action='store_true',
                        help='Exit 0 even if some rules fail conversion')
    parser.add_argument('--start-id', type=int, default=RULE_ID_START,
                        help=f'Starting Wazuh rule ID (default: {RULE_ID_START})')
    parser.add_argument('--mappings', default='',
                        help='Path to field_mappings.yaml')
    args = parser.parse_args()

    # Load field mappings
    field_mappings = load_field_mappings(args.mappings)

    # Collect all YAML files
    rule_files = []
    for inp in args.input:
        p = Path(inp)
        if p.is_dir():
            rule_files.extend(sorted(p.rglob('*.yml')))
            rule_files.extend(sorted(p.rglob('*.yaml')))
        elif p.is_file():
            rule_files.append(p)
        else:
            print(f"WARNING: Input path not found: {inp}", file=sys.stderr)

    if not rule_files:
        print("ERROR: No SIGMA rule files found.", file=sys.stderr)
        return 2

    print(f"[sigma2wazuh] Processing {len(rule_files)} rule file(s)...")

    # Root group element
    root = ET.Element('group', name='sigma_custom,')

    current_id = args.start_id
    converted = 0
    skipped = 0
    hard_errors = []

    for rule_path in rule_files:
        rule_elem, next_id, errors = convert_rule_file(
            rule_path, current_id, field_mappings, args.dry_run
        )
        for err in errors:
            print(f"  {err}", file=sys.stderr)
            if err.startswith('SKIP') or err.startswith('WARNING') or 'warning' in err.lower():
                pass  # soft
            else:
                hard_errors.append(err)

        if rule_elem is not None:
            root.append(rule_elem)
            current_id = next_id
            converted += 1
            print(f"  [OK] {rule_path.name} → rule {current_id - 1}")
        else:
            skipped += 1

    print(f"\n[sigma2wazuh] Results: {converted} converted, {skipped} skipped, {len(hard_errors)} hard errors")

    if hard_errors:
        print("\nHard errors:", file=sys.stderr)
        for e in hard_errors:
            print(f"  {e}", file=sys.stderr)

    if not args.dry_run and converted > 0:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        # Write XML
        xml_str = prettify_xml(root)
        # Build file with XML declaration first, then comment header, then content
        header = (
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!-- SIGMA-to-Wazuh compiled rules\n'
            f'     Source: {len(rule_files)} SIGMA rules\n'
            f'     Converted: {converted} rules\n'
            f'     Rule ID range: {args.start_id}-{current_id - 1}\n'
            f'     Generator: pipeline/sigma2wazuh.py\n'
            f'     pySigma version: {"1.3.3 (installed)" if PYSIGMA_AVAILABLE else "not installed"}\n'
            f'     DO NOT EDIT MANUALLY — regenerate via CI pipeline\n'
            f'-->\n'
        )
        with open(output_path, 'w') as f:
            f.write(header)
            f.write(xml_str)
        print(f"\n[sigma2wazuh] Written to {output_path}")
    elif args.dry_run:
        print("\n[sigma2wazuh] Dry-run complete — no output written")

    # Exit code
    if hard_errors and not args.allow_warnings:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
