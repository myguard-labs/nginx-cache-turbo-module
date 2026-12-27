# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Independent expected crawler wire values from the fixture contract."""


def crawler_values(contract, value=0):
    crawler = contract["crawler"]
    return {
        family["key"]: (dict.fromkeys(crawler["results"], value)
                        if family["labels"] else value)
        for family in crawler["families"]
    }


def crawler_samples(family, values):
    name = family["name"]
    value = values[family["key"]]
    if family["labels"]:
        return {(name, f'result="{result}"'): count for result, count in value.items()}
    return {(name, ""): value}


def crawler_exposition(contract, values, *, openmetrics=False):
    blocks = []
    for family in contract["crawler"]["families"]:
        name = family["name"]
        wire_name = name.removesuffix("_total") if openmetrics else name
        samples = []
        for (sample, labels), value in crawler_samples(family, values).items():
            tags = f"{{{labels}}}" if labels else ""
            samples.append(f"{sample}{tags} {value}\n")
        blocks.append(f"# HELP {wire_name} {family['help']}\n"
                      f"# TYPE {wire_name} {family['type']}\n"
                      + "".join(samples))
    return blocks
