"""Ordinary chat-template code that resembles an attack, and attacks that
resemble it.

Nothing here is rendered, and Jinja is never imported.
"""

import time

import pytest

from aisbom.safety import JINJA_TEMPLATE_MAX_CHARS, scan_jinja_template

CALL = "JINJA_DANGEROUS_CALL: system"
NS = "{% set ns = namespace(system='', n=-1) %}"


@pytest.mark.parametrize("name", ["lipsum", "cycler", "joiner"])
@pytest.mark.parametrize("test", [
    "is defined", "is not defined", "is undefined", "is not undefined", "is\n  defined",
])
def test_asking_whether_a_global_exists_is_clean(name, test):
    template = "{% if " + name + " " + test + " and x %}a{% endif %}"
    assert scan_jinja_template(template) == []


@pytest.mark.parametrize("use", [
    "{{ lipsum }}",
    "{{ lipsum() }}",
    "{{ lipsum is string }}",
    "{{ lipsum is defined.x }}",
    "{{ lipsum is defined(1) }}",
    "{{ lipsum is definedx }}",
    "{{ lipsum if lipsum is defined }}",
    "{% if lipsum is defined %}{{ lipsum.x }}{% endif %}",
    "{% set f = lipsum %}{{ lipsum is defined }}",
    "{{ [lipsum] is defined }}",
    "{{ (lipsum) is defined }}",
])
def test_any_other_use_of_the_global_is_found(use):
    assert "JINJA_CONTEXT_LEAK: lipsum" in scan_jinja_template(use)


@pytest.mark.parametrize("body", [
    "{{ ns.system }}",
    "{{ ns . system }}",
    "{% if ns.system or tools %}{{- 'a' + ns.system + 'b' -}}{% endif %}",
    "{% set ns.system = messages[0]['content'] %}",
    "{% set ns.system = (ns.system.rstrip() + 'a') if ns.system else 'b' %}",
    "{% set ns.system = text(m.content) | trim %}",
    "{% set ns = namespace(system=none) %}{{ ns.system }}",
])
@pytest.mark.parametrize("binding", [NS, "{%- set ns=namespace() -%}", "{%+ set ns = namespace ( a=1 ) +%}"])
def test_a_field_on_the_templates_own_namespace_is_clean(binding, body):
    assert scan_jinja_template(binding + body) == []


@pytest.mark.parametrize("template", [
    # Called.
    NS + "{{ ns.system(1) }}",
    NS + "{{ ns.system (1) }}",
    NS + "{{ ns.system\n(1) }}",
    NS + "{{ (ns.system)(1) }}",
    NS + "{{ ( ns.system ) (1) }}",
    NS + "{{ ((ns.system))(1) }}",
    NS + "{{ [ns.system](1) }}",
    NS + "{% call ns.system(1) %}{% endcall %}",
    # Something else's field.
    NS + "{{ os.system }}",
    NS + "{{ x.ns.system }}",
    NS + "{{ x . ns . system }}",
    NS + "{{ xns.system }}",
    NS + "{{ ns.x.system }}",
    NS + "{{ ns['x'].system }}",
    NS + "{{ ns.system }}{{ os.system }}",
    NS + "{% set f = os.system %}{{ f(1) }}",
    NS + "{% set ns.system = os.system %}",
    "{% set ns = namespace(system=os.system) %}{{ ns.system }}",
    "{% if false %}{% set os = namespace() %}{% endif %}{% set f = os.system %}",
    # No namespace, or not only a namespace.
    "{{ ns.system }}",
    "{{ 'x' }}{# {% set ns = namespace() %} #}{{ ns.system }}",
    "{% raw %}{% set ns = namespace() %}{% endraw %}{{ ns.system }}",
    "{{ '{% set ns = namespace() %}' }}{{ ns.system }}",
    "{% set ns = os %}{{ ns.system }}",
    NS + "{% set ns = os %}{{ ns.system }}",
    "{% set ns = namespace() if false else os %}{{ ns.system }}",
    "{% set ns = namespace().x %}{{ ns.system }}",
    "{% set ns = namespace() or os %}{{ ns.system }}",
    "{% set ns = os or namespace() %}{{ ns.system }}",
    "{% set ns = namespace(a=f(1)) %}{{ ns.system }}",
    "{% set ns = x.namespace() %}{{ ns.system }}",
    NS + "{% set ns, y = os, 1 %}{{ ns.system }}",
    NS + "{% set y, ns = 1, os %}{{ ns.system }}",
    NS + "{% set (ns) = os %}{{ ns.system }}",
    NS + "{% set ns %}a{% endset %}{{ ns.system }}",
    NS + "{% set ns | upper %}a{% endset %}{{ ns.system }}",
    NS + "{% for ns in [os] %}{{ ns.system }}{% endfor %}",
    NS + "{% for a, ns in x %}{{ ns.system }}{% endfor %}",
    NS + "{% with ns = os %}{{ ns.system }}{% endwith %}",
    NS + "{% macro m(ns) %}{{ ns.system }}{% endmacro %}{{ m(os) }}",
    NS + "{% macro m(ns=os) %}{{ ns.system }}{% endmacro %}{{ m() }}",
    NS + "{% macro ns() %}a{% endmacro %}{{ ns.system }}",
    NS + "{% call(ns) m() %}{{ ns.system }}{% endcall %}",
    NS + "{% import 'a' as ns %}{{ ns.system }}",
    NS + "{% from 'a' import ns %}{{ ns.system }}",
    NS + "{% from 'a' import b as ns, c %}{{ ns.system }}",
    # `namespace` is not Jinja's own.
    "{% set namespace = f %}" + NS + "{{ ns.system }}",
    "{% set namespace, y = f, 1 %}" + NS + "{{ ns.system }}",
    "{% macro namespace() %}a{% endmacro %}" + NS + "{{ ns.system }}",
    "{%- macro\n namespace () -%}a{% endmacro %}" + NS + "{{ ns.system }}",
    "{% macro m(namespace) %}" + NS + "{{ ns.system }}{% endmacro %}",
    "{% for namespace in [f] %}" + NS + "{{ ns.system }}{% endfor %}",
    "{% for namespace, y in x %}" + NS + "{{ ns.system }}{% endfor %}",
    "{% with namespace = f %}" + NS + "{{ ns.system }}{% endwith %}",
    "{% from 'a' import namespace %}" + NS + "{{ ns.system }}",
    "{% import 'a' as namespace %}" + NS + "{{ ns.system }}",
    "{% call(namespace) m() %}" + NS + "{{ ns.system }}{% endcall %}",
    # The structure can't be followed.
    NS + "{{ ns.system }}{{ ( }}",
])
def test_a_lookalike_is_found(template):
    assert CALL in scan_jinja_template(template)


@pytest.mark.parametrize("name", ["popen", "Popen", "eval", "compile", "getattr"])
def test_only_the_system_field_is_exempt(name):
    template = NS + "{{ ns." + name + " }}"
    assert f"JINJA_DANGEROUS_CALL: {name}" in scan_jinja_template(template)


@pytest.mark.parametrize("unit", [
    "{{ ns.system }}", "ns.system ) ", "ns.system", "ns ", "ns.", "namespace ", "macro namespace ",
    "{% set ns = namespace(", "{% set ns = namespace() ", "lipsum is not ", "lipsum is ", "lipsum ",
])
def test_hostile_repetition_stays_fast(unit):
    body = unit * (JINJA_TEMPLATE_MAX_CHARS // len(unit) - 4)
    started = time.perf_counter()
    for template in (NS + body, NS + "{{ " + body + " }}"):
        scan_jinja_template(template[:JINJA_TEMPLATE_MAX_CHARS])
    assert time.perf_counter() - started < 10
