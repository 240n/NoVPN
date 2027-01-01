"""Shared offline fixture for the two public endpoints and release file downloads."""
import copy
import hashlib


class PublicRelease:
    path = "/repos/240n/NoVPN"

    def __init__(self, tag):
        self.repo = dict(id=1505642998, full_name="240n/NoVPN", private=False)
        self.info = dict(id=123, url="https://api.github.com" + self.path + "/releases/123",
                         tag_name=tag, draft=False, prerelease=False, body="changes", assets=[])
        self.files = {}
        self.requests = []

    def add(self, name, data):
        items = self.info["assets"]
        item = next((a for a in items if a["name"] == name), None)
        if item is None:
            item = dict(name=name, id=1000 + len(items))
            items.append(item)
        item.update(
            state="uploaded", size=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest(),
            browser_download_url="https://github.com/240n/NoVPN/releases/download/" + self.info["tag_name"] + "/" + name,
        )
        self.files[name] = data
        return item

    def metadata(self, path):
        self.requests.append(path)
        if path == self.path:
            return copy.deepcopy(self.repo)
        if path != self.path + "/releases/latest":
            raise AssertionError(path)
        return copy.deepcopy(self.info)

    def download(self, path, size):
        self.requests.append(path)
        name = path.rsplit("/", 1)[-1]
        if path != "/240n/NoVPN/releases/download/" + self.info["tag_name"] + "/" + name:
            raise AssertionError(path)
        entry = next(item for item in self.info["assets"] if item["name"] == name)
        if size != entry["size"]:
            raise AssertionError(size)
        return self.files[name]
