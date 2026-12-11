from markdown import Markdown


def heading_index(document):
    renderer = Markdown(extensions=["toc", "footnotes"])
    renderer.convert(document)
    return [{"id": node["id"], "label": node["name"]} for node in renderer.toc_tokens]
