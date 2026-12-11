from packaging.specifiers import SpecifierSet


def eligible_releases(constraint, offered):
    return {"eligible": list(SpecifierSet(constraint).filter(offered))}
