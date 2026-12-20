from owlnest.oui import mac_privato, produttore


def test_privato():
    assert mac_privato("f6:72:fe:81:0d:78") and not mac_privato("fc:22:f4:c4:00:ad")


def test_produttore():
    assert produttore("f6:72:fe:81:0d:78", "Galaxy-S21") == "Samsung"
    assert produttore("f6:72:fe:81:0d:78", "") == ""
    assert produttore("fc:22:f4:c4:00:ad")
