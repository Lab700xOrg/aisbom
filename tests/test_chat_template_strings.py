"""Calls and attribute names that a chat template spells out in strings.

Nothing here is rendered, and Jinja is never imported.
"""

import time

import pytest
from typer.testing import CliRunner

from aisbom import safety
from aisbom.cli import app
from aisbom.mock_generator import create_mock_gguf_with_template
from aisbom.safety import jinja_threats_are_critical, scan_jinja_template
from aisbom.vex import FINDING_CLASSES_BY_ID, STATUS_AFFECTED, STATUS_UNDER_INVESTIGATION
from aisbom.vex import _classify, signals_from_artifact

COMPUTED = "JINJA_COMPUTED_CALL"


@pytest.mark.parametrize("template", [
    "{{ os['system'](1) }}",
    '{{ os["system"](1) }}',
    "{{ os [ 'system' ] ( 1 ) }}",
    "{{ os['sys' 'tem'](1) }}",
    "{{ os['sys' ~ 'tem'](1) }}",
    "{{ os['sys' + 'tem'](1) }}",
    "{{ os[('system')](1) }}",
    "{{ os[('sys') ~ ('tem')](1) }}",
    "{{ (os['system'])(1) }}",
    r"{{ os['\x73ystem'](1) }}",
    r"{{ os['system'](1) }}",
    r"{{ os['\163ystem'](1) }}",
    "{% set _ = os['system'](1) %}",
])
def test_a_called_string_subscript_is_a_call(template):
    assert "JINJA_DANGEROUS_CALL: system" in scan_jinja_template(template)


@pytest.mark.parametrize("name", ["popen", "Popen", "check_output", "subprocess", "importlib"])
def test_names_that_are_never_data_need_no_call(name):
    threats = scan_jinja_template("{% set f = x['" + name + "'] %}")
    assert threats == [f"JINJA_DANGEROUS_CALL: {name}"]


@pytest.mark.parametrize("template", [
    "{{ ['subprocess'] }}",
    "{%- for x in ['popen'] -%}{{ x }}{% endfor %}",
    "{% if x in ['subprocess'] %}{% elif x not in ['popen'] %}{% endif %}",
    "{% if ['popen'] %}{% endif %}{%- if ['popen'] %}{% endif %}",
    "{% set a = ['popen'] %}{{ f(['popen'], ['popen']) }}{{ {'k': ['popen']} }}",
    "{{ a if b else ['popen'] }}{{ a or ['popen'] }}{{ a and ['popen'] }}",
    "{{ a.b in ['popen'] }}{{ a['b'] in ['popen'] }}{{ f(a) in ['popen'] }}{{ 'a' in ['popen'] }}",
    "{{ a ~ ['popen'] }}{{ a + ['popen'] }}{{ a == ['popen'] }}{{ [['popen']] }}",
])
def test_a_list_is_not_a_lookup(template):
    assert scan_jinja_template(template) == []


@pytest.mark.parametrize("template", [
    "{{ x ['popen'] }}",
    "{{ x.y['popen'] }}{{ 1 }}",
    "{{ f(x)['popen'] }}",
    "{{ x[0]['popen'] }}",
    "{{ {}['popen'] }}",
    "{{ ''['popen'] }}",
    "{{ in['popen'] }}",
    "{% if in['popen'] %}{% endif %}",
    "{% if if['popen'] %}{% endif %}",
    "{{ not in['popen'] }}",
    "{{ a in in['popen'] }}",
    "{{ a if else['popen'] }}",
    "{{ a not in or['popen'] }}",
    "{{ x.in['popen'] }}",
    "{{ x.not['popen'] }}",
    "{{ 1 - not['popen'] }}",
    "{{ a ~ not['popen'] }}",
    "{{ elif['popen'] }}",
    "{% elif in['popen'] %}",
    "{{ not not in['popen'] }}",
    "{{ x is y if['popen'] }}",
    "{{ x is not y.z if['popen'] }}",
    "{{ x is and in['popen'] }}",
    "{{ x is" + " " * 500 + "y if['popen'] }}",
    "{{ x is not" + " y." * 200 + "z if['popen'] }}",
    "{{ x is " + "y" * 500 + " if['popen'] }}",
    "{{ " + "x" * 400 + " is " + "y" * 115 + " if['popen'] }}",
    "{{ x" + " " * 200 + "['popen'] }}",
    "{{ " + "in " * 20 + "['popen'] }}",
])
def test_a_lookup_is_not_a_list(template):
    assert "JINJA_DANGEROUS_CALL: popen" in scan_jinja_template(template)


@pytest.mark.parametrize("template", [
    "{{ ''['__cl' ~ 'ass__'] }}",
    "{{ ''['__cl' 'ass__'] }}",
    "{{ ''['__cl' + 'ass__'] }}",
    "{{ ''[('__cl') ~ ('ass__')] }}",
    r"{{ ''['\x5f\x5fclass\x5f\x5f'] }}",
    r"{{ ''['\x5f_cl' ~ 'ass_\x5f'] }}",
    "{% set n = '__cl' ~ 'ass__' %}{{ ''[n] }}",
    "{{ [''] | map(attribute='__cl' ~ 'ass__') | list }}",
])
def test_a_built_attribute_name_is_found(template):
    assert "JINJA_SANDBOX_ESCAPE: __class__" in scan_jinja_template(template)


@pytest.mark.parametrize("template", [
    "{{ [''] | map('attr', x) | list }}",
    "{{ ['']|map( 'at' ~ 'tr', x) | list }}",
    "{% filter attr('x') %}a{% endfilter %}",
    "{%- filter  attr('x') -%}a{% endfilter %}",
])
def test_attr_without_a_pipe_is_found(template):
    threats = scan_jinja_template(template)
    assert threats == ["JINJA_ATTR_FILTER"]
    assert jinja_threats_are_critical(threats)


@pytest.mark.parametrize("template", [
    "{{ x[y](1) }}",
    "{{ x[0](1) }}",
    "{{ (x)(1) }}",
    "{{ f()(1) }}",
    "{{ x['sys' ~ y](1) }}",
    "{{ x['metsys'[::-1]](1) }}",
])
def test_calling_a_value_is_medium(template):
    threats = scan_jinja_template(template)
    assert threats == [COMPUTED]
    assert not jinja_threats_are_critical(threats)


@pytest.mark.parametrize("template", [
    "{{ role_indicators['system'] }}",
    "{% if m['system'] %}{{ m['system'] }}{% endif %}",
    "{{ m['system']['compile'] }}",
    "{{ m['content'].strip() }}{{ m['content'] | trim }}",
    "{{ f(1) }}{{ m.f(1) }}{{ raise_exception('x') }}",
    "{% macro f(a) %}{{ a }}{% endmacro %}{{ f(1) }}",
    "{% set ns = namespace(a=1) %}{% set default = 1 %}{{ x | default(default) }}",
    "{% for m in messages if (m.a) %}{{ m.b }}{% endfor %}",
    "{% if x in ['a', 'b'] and (y) %}{% endif %}",
    "{% set a = not (x and y) %}{% for m in z if not (m) %}{% endfor %}",
    "{% if a not in (x, y) %}{% elif (a) %}{% endif %}",
    "{{ x | map('upper') | list }}{{ x | map(attribute='text') | list }}",
    "{% filter trim %}a{% endfilter %}",
    "{{ 'a' ~ x ~ 'b' }}{{ '__' }}{{ 'it\\'s' }}",
    r"{{ '\N{nope}' }}",
])
def test_ordinary_code_is_clean(template):
    assert scan_jinja_template(template) == []


def test_a_template_cannot_forge_a_literal_mark():
    template = "{{ x[\ue0000\ue001] }}{{ '__cl' }}\ue0009\ue001{{ ( \ue0009\ue001"
    assert scan_jinja_template(template) == []


def _statement(threats):
    artifact = {
        "name": "m.gguf", "framework": "GGUF", "risk_level": "MEDIUM",
        "details": {"chat_template_present": True, "chat_template_threats": threats},
    }
    cls = FINDING_CLASSES_BY_ID["AISBOM-GGUF-TEMPLATE-INJECTION"]
    return _classify(cls, signals_from_artifact(artifact))[0]


@pytest.mark.parametrize("threats,status", [
    ([COMPUTED], STATUS_UNDER_INVESTIGATION),
    (["[tokenizer.chat_template.tool_use] " + COMPUTED], STATUS_UNDER_INVESTIGATION),
    ([COMPUTED, "JINJA_DANGEROUS_CALL: system"], STATUS_AFFECTED),
])
def test_vex_does_not_call_an_unread_call_affected(threats, status):
    assert _statement(threats) == status


@pytest.mark.parametrize("template,code", [
    ("{{ x[y](1) }}", 0),
    ("{{ os['system'](1) }}", 2),
])
def test_exit_code(tmp_path, monkeypatch, template, code):
    monkeypatch.setenv("AISBOM_OFFLINE", "1")
    create_mock_gguf_with_template(tmp_path / "m.gguf", chat_template=template)
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--output", str(tmp_path / "o.json")])
    assert result.exit_code == code


@pytest.mark.parametrize("unit", [
    "['a' ", "('a' ~ ", "[(", "])", ")  ", "{% set x ", "{% for x ", "x ", "x.", "|map(",
    "{{ 'a' }}", "{{ x['a' 'b'] }}", "'\\x5f' ", "{% set a = 1 %}{{ a }}", "~", " ",
])
def test_hostile_repetition_stays_fast(unit):
    size = safety.JINJA_TEMPLATE_MAX_CHARS
    body = unit * (size // len(unit))
    started = time.perf_counter()
    for template in (body, "{{ " + body[:size - 6] + " }}", "{% set " + body[:size - 10] + " %}"):
        scan_jinja_template(template)
    assert time.perf_counter() - started < 10
