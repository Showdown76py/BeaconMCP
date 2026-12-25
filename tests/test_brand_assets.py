import re
from importlib.resources import files
from xml.etree import ElementTree

ASSETS = files("beaconmcp").joinpath("assets")
SHAPES = {
    f"{{http://www.w3.org/2000/svg}}{tag}"
    for tag in ("svg", "g", "path", "circle", "rect")
}


def test_brand_vectors_are_self_contained():
    # sign-in pages may inline these without a static asset route
    for name in (
        "mark",
        "mark-light",
        "mark-dark",
        "wordmark-mono",
        "wordmark-light",
        "wordmark-dark",
        "favicon",
    ):
        source = ASSETS.joinpath(f"{name}.svg").read_bytes()
        assert b"<!" not in source and b"<?" not in source
        root = ElementTree.fromstring(source)
        width = 600 if name.startswith("wordmark") else 100
        assert root.get("viewBox") == f"0 0 {width} 100"
        assert root.get("aria-label") == "BeaconMCP"
        for node in root.iter():
            assert node.tag in SHAPES
            assert node.attrib.keys() <= {
                "aria-label",
                "cx",
                "cy",
                "d",
                "fill",
                "fill-rule",
                "height",
                "r",
                "role",
                "rx",
                "transform",
                "viewBox",
                "width",
            }
            assert re.fullmatch(
                r"currentColor|#[0-9A-Fa-f]{6}", node.get("fill", "currentColor")
            )
