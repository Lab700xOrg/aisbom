"""Which parts of a chat template count as code.

A template is mostly text it prints, which cannot execute. Reading that text as
code flags ordinary prose; reading code as text misses a call. Nothing here is
rendered, and Jinja is never imported.
"""

import time

import pytest

from aisbom.mock_generator import create_mock_gguf_with_template
from aisbom.safety import scan_jinja_template
from aisbom.scanner import DeepScanner

CALL = "JINJA_DANGEROUS_CALL: system"


@pytest.mark.parametrize("template", [
    "Her operating system. {{ x }}",
    "A reasoning system. Your purpose: {% if r == 'system' %}a{% endif %}",
    "It isn't an operating system. It's {{ x }} and the system(s) aren't",
    "Ask the joiner, or use pickle. {{ x }}",
    "{% raw %}os.system(1){% endraw %}{{ x }}",
    "{%- raw -%}{{ os.system(1) }}{%+ endraw +%}{{ x }}",
    "{# {{ os.system(1) }} #}{{ x }}",
    "{{ 'os.system(1)' }}",
    "{{ {'a': {'b': [1, (2)]}} }} the system. {{ 5 % 2 }} the system.",
    r"{{ 'it\'s' }} the system. {{ 'x' }}",
    "{ system. } %} }} #} system.",
    "system.",
])
def test_text_is_not_code(template):
    assert scan_jinja_template(template) == []


@pytest.mark.parametrize("template", [
    "it's {{ os.system(1) }} it's",
    'a " {{ os.system(1) }} "',
    "{{ '{#' }}{{ os.system(1) }}{{ '#}' }}",
    "{% raw %}{{ ' {% endraw %}{{ os.system(1) }}{{ ' ' }}",
    "{# ' #}{{ os.system(1) }}{# ' #}",
    "{# {% raw %} #}{{ os.system(1) }}{# {% endraw %} #}",
    "{{ '{% raw %}' }}{{ os.system(1) }}{{ '{% endraw %}' }}",
    "{{ '}}' ~ os.system(1) }}",
    "{% set _ = '%}' ~ os.system(1) %}",
    r"{{ '\'}}' ~ os.system(1) }}",
    "{{ {'a': {'b': {}}} ~ os.system(1) }}",
    "{{ {'a': {'b': os.system(1)}} }}",
    "{% set _ = {'a': 5 %(3)} ~ os.system(1) %}",
    "{%- set _ =\n  os.system(\n  1) -%}",
    "{{-\nos\n.\nsystem(1)\n-}}",
    "{%+ set _ = os.system(1) +%}",
    "{{{'a': os.system(1)}}}",
])
def test_code_is_found(template):
    assert CALL in scan_jinja_template(template)


@pytest.mark.parametrize("template", [
    "{{ os.system(1)",
    "{{ 'open }} {{ os.system(1) }}",
    "{# open {{ os.system(1) }}",
    "{% raw %}{{ os.system(1) }}",
    "{{ ( }} {{ os.system(1) }}",
    "{{ ) }} {{ os.system(1) }}",
    "{{ (] }} {{ os.system(1) }}",
    "{{ x %} {{ os.system(1) }}",
    "{% x }} {{ os.system(1) }}",
    r"{{ \' }}{{ os.system(1) }}{{ \' }}",
    "{{ {# ' #} }}{{ os.system(1) }}{{ ' }}",
])
def test_a_malformed_template_is_read_unstripped(template):
    assert CALL in scan_jinja_template(template)


def test_a_call_before_the_malformed_part_is_kept():
    assert CALL in scan_jinja_template("{{ os.system(1) }}{{ ( }}")


@pytest.mark.parametrize("template", [
    "{% set c %}__class__{% endset %}{{ ''[c] }}",
    "{% macro m() %}__class__{% endmacro %}{{ ''[m()] }}",
    "{% set c %}{% raw %}__class__{% endraw %}{% endset %}{{ ''[c] }}",
    "{{ ''['__class__'] }}",
])
def test_attribute_names_are_found_outside_code(template):
    """Captured output text and string literals can both name an attribute."""
    assert "JINJA_SANDBOX_ESCAPE: __class__" in scan_jinja_template(template)


@pytest.mark.parametrize("tag", ["{%", "{%-", "{%+"])
def test_inclusion_is_found_with_any_whitespace_control(tag):
    assert scan_jinja_template(tag + " include 'a' %}") == [
        "JINJA_TEMPLATE_INCLUSION: include"
    ]


@pytest.mark.parametrize("unit", [
    "{{", "{%", "{#", "{{ '", "{{ ( ", "{{ x }}", "{% raw %}", "{%   ", "{{ {", "'", "}}", "\\",
])
def test_hostile_repetition_stays_fast(unit):
    started = time.perf_counter()
    scan_jinja_template(unit * (200_000 // len(unit)))
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("template,critical", [
    ("It's an operating system. {{ x }}", False),
    ("It's {{ os.system(1) }} isn't it", True),
])
def test_the_verdict_reaches_the_artifact(tmp_path, template, critical):
    path = tmp_path / "model.gguf"
    create_mock_gguf_with_template(path, chat_template=template)
    artifact = DeepScanner(str(path))._inspect_gguf(path)
    assert ("CRITICAL" in artifact["risk_level"]) is critical
