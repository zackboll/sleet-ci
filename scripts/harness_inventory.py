"""Derive the expected variant inventory inside the pinned harness (no broker traffic)."""

import json
import os

from la_cal_harness.config import load_config
from la_cal_harness.oms_json.generator import OMSJsonGenerator
from la_cal_harness.oms_json.variants import MessageVariantFactory
from la_cal_harness.oms_json.constraints import SchemaIntrospector


config = load_config(os.environ["LACAL_CONFIG"])
factory = MessageVariantFactory(OMSJsonGenerator(config.xsd_path), SchemaIntrospector(config.xsd_path))
inventory = []
for topic in config.topics:
    for variant in factory.generate(topic.message_type, "exhaustive"):
        inventory.append({
            "variant_id": f"{topic.message_type}:{variant.strategy}:{variant.description}",
            "message_type": topic.message_type,
            "strategy": variant.strategy,
            "tier": variant.tier,
            "expected": variant.expected,
        })
print(json.dumps(inventory, sort_keys=True))