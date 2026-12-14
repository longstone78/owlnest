from owlnest.eventi import eventi, serie_traffico


def test_eventi_dal_piu_recente():
    s = [{"client": {"mac_address": "AA:BB"}, "ssid": "Casa", "device": "lab",
          "start_time": "2026-12-14T10:00:00+01:00", "stop_time": "2026-12-14T11:00:00+01:00"}]
    n = [{"message": '<p>Device <a href="x">ap&amp;1</a> is down</p>', "timestamp": "2026-12-14T10:30:00+01:00"}]
    e = eventi(s, n, {"aa:bb": "Telefono"}, {"lab": "Sala"})
    assert [x["tipo"] for x in e] == ["scollegato", "avviso", "collegato"]
    assert e[0]["dispositivo"] == "Telefono" and e[0]["ap"] == "Sala" and e[1]["testo"] == "Device ap&1 is down"


def test_serie_traffico():
    d = {"set": {"data": [{"key": "inpass", "values": [[2, 10.0], [1, float("nan")], [3, 1]]},
                          {"key": "outpass", "values": [[2, 1], [3, None]]}]}}
    assert serie_traffico(d, 2) == [[2, 80, 8], [3, 8, None]]
    assert serie_traffico({}, 10) == []


def test_volumi():
    from owlnest.eventi import volumi
    ora = 3_600_000
    serie = lambda k, v: {"key": k, "values": [[i * ora, x] for i, x in enumerate(v)]}
    d = {"set": {"data": [serie("inpass", [10, 10, float("nan"), 10]), serie("outpass", [1, 1, 1, 1])]}}
    r = volumi(d, {"tutto": (0, 4 * 3600), "fine": (3 * 3600, 4 * 3600), "prima": (-86400, 3600)})
    assert r["tutto"] == {"giu": 3 * 36000, "su": 3 * 3600, "ore_mancanti": 1, "dal": None}
    assert r["fine"]["giu"] == 36000
    assert r["prima"]["dal"] == 0
