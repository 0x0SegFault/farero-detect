"""Farero Android pySigma processing pipelines.

Maps the Farero event-model field names (see ../../schema/event-model.md) onto a
backend schema and binds Farero rules to the Android logsource taxonomy
(see ../taxonomy.md).

Two important facts about how this is actually used:

1. `sigma-cli -p` does NOT accept a Python file. It accepts a pipeline
   *identifier* (from an installed pySigma plugin) or a *YAML* pipeline file.
   So you cannot run `sigma convert -p sigma/pipeline/android.py`. Use the
   equivalent YAML pipelines in this directory, e.g.:

       sigma convert -t splunk \
           -p sigma/pipeline/android.yml \
           -p sigma/pipeline/android-ioc-splunk.yml \
           sigma/rules/

   or install this module as a pySigma plugin (see below) and run:

       sigma convert -t splunk -p farero_android -p farero_android_ioc_splunk sigma/rules/

   This file is the canonical, programmatic form of those pipelines and the
   source for the plugin package.

2. IOC-feed placeholders (%farero_known_bad_apk%, %farero_known_stalkerware_pkg%)
   are resolved by a *placeholder transformation* in the pipeline, not by a
   sigma-cli flag. `|expand` in a rule marks a value as a placeholder; a
   transformation (value_placeholders / file_placeholders /
   query_expression_placeholders) replaces it. See android-ioc-splunk.yml
   and docs/sigma-backend.md.

Plugin packaging (for `sigma list pipelines` / `-p farero_android`): pySigma
discovers pipelines as a namespace package `sigma.pipelines`. Ship this module
as `sigma/pipelines/farero/__init__.py` exposing the `pipelines` dict below;
`sigma.plugins.InstalledSigmaPlugins.autodiscover()` then finds it. No
setuptools entry point is required. See docs/sigma-backend.md.
"""

from __future__ import annotations

from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    FieldMappingTransformation,
)
from sigma.processing.transformations.placeholder import (
    QueryExpressionPlaceholderTransformation,
)
from sigma.processing.conditions import LogsourceCondition


# Farero event-model field -> example backend (Splunk) field.
# Rules reference event-model names only; swap this map for another SIEM
# (Elastic ECS, Sentinel, ...) without touching the rules.
FIELD_MAP = {
    "tag": "farero_tag",
    "category": "farero_category",
    "source": "farero_source",
    "device_id": "farero_device_id",
    "process_name": "process",
    "apk_sha256": "file_hash",
    "package_name": "app",
    "version_code": "app_version",
    "cert_subject": "cert_subject",
    "command": "command",
    "restriction": "restriction",
    "admin_package": "admin_app",
    "verified_boot_state": "boot_state",
    "outcome": "action",
}

# Collector source marker per logsource service: lets the SIEM scope the
# search to the Farero collector's data, and ties each Farero service to an
# index-time field value.
_SERVICES = ("security_log", "logcat", "intrusion_log")


def android_pipeline() -> ProcessingPipeline:
    """Core taxonomy pipeline: event-model field names -> backend fields, and
    bind every Android rule to the collector source. Backend-neutral."""
    items = [
        ProcessingItem(
            identifier="farero_android_fields",
            transformation=FieldMappingTransformation(FIELD_MAP),
            rule_conditions=[LogsourceCondition(product="android")],
        ),
    ]
    for service in _SERVICES:
        items.append(
            ProcessingItem(
                identifier=f"farero_android_source_{service}",
                transformation=AddConditionTransformation({"farero_source": service}),
                rule_conditions=[
                    LogsourceCondition(product="android", service=service)
                ],
            )
        )
    return ProcessingPipeline(name="farero-android", priority=20, items=items)


def android_ioc_splunk_pipeline() -> ProcessingPipeline:
    """Resolve IOC-feed placeholders to Splunk lookup subsearches, so the feed
    lives as a Splunk lookup (maintained by farero-intel) and stays current
    without re-converting rules. Runs after the core pipeline (priority 30) so
    the lookup references the mapped backend field name."""
    return ProcessingPipeline(
        name="farero-android-ioc-splunk",
        priority=30,
        items=[
            ProcessingItem(
                identifier="farero_resolve_ioc_lookup",
                transformation=QueryExpressionPlaceholderTransformation(
                    expression="{field} IN [| inputlookup {id} | fields {field}]",
                    mapping={
                        "farero_known_bad_apk": "farero_known_bad_apk.csv",
                        "farero_known_stalkerware_pkg": "farero_known_stalkerware_pkg.csv",
                    },
                ),
            ),
        ],
    )


# pySigma plugin discovery: identifier -> factory returning a ProcessingPipeline.
pipelines = {
    "farero_android": android_pipeline,
    "farero_android_ioc_splunk": android_ioc_splunk_pipeline,
}
