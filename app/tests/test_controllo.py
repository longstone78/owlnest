import pytest
from datetime import datetime

from owlnest.controllo import (
    valida_orari,
    valida_servizi,
    in_pausa,
    descrivi_orari,
    client_adguard,
    uguali_adguard,
    script_installa_ap,
)
from owlnest.azioni import ErroreAzione


def test_in_pausa_regola_lun_ven_sera():
    regola = {'giorni': [0, 1, 2, 3, 4], 'da': '21:30', 'a': '07:00'}
    regole = [regola]
    
    # Lunedì 2026-12-07 22:00 -> True (è lunedì, dopo le 21:30)
    assert in_pausa(regole, datetime(2026, 12, 7, 22, 0)) is True
    
    # Lunedì 2026-12-07 21:29 -> False (è lunedì, ma prima delle 21:30)
    assert in_pausa(regole, datetime(2026, 12, 7, 21, 29)) is False
    
    # Martedì 2026-12-08 06:59 -> True (è martedì, ma la pausa è iniziata lunedì sera e va fino alle 07:00 di martedì)
    # La logica è: se il giorno corrente è nei giorni della regola E l'ora è >= da, OPPURE se il giorno precedente era nei giorni della regola E l'ora è < a.
    # Qui: g=1 (martedì). (g-1)%7 = 0 (lunedì) che è in giorni. t=419 (06:59) < a=420 (07:00). Quindi True.
    assert in_pausa(regole, datetime(2026, 12, 8, 6, 59)) is True
    
    # Martedì 2026-12-08 07:00 -> False (la pausa finisce alle 07:00, quindi alle 07:00 esatte non è più in pausa)
    assert in_pausa(regole, datetime(2026, 12, 8, 7, 0)) is False
    
    # Lunedì 2026-12-07 06:00 -> False (è lunedì, ma la pausa della domenica non esiste perché domenica non è nei giorni)
    # g=0 (lunedì). (g-1)%7 = 6 (domenica) che NON è in giorni [0,1,2,3,4]. Quindi False.
    assert in_pausa(regole, datetime(2026, 12, 7, 6, 0)) is False
    
    # Sabato 2026-12-12 06:00 -> True (venerdì sera inizia la pausa, sabato mattina finisce)
    # g=5 (sabato). (g-1)%7 = 4 (venerdì) che è in giorni. t=360 (06:00) < a=420 (07:00). Quindi True.
    assert in_pausa(regole, datetime(2026, 12, 12, 6, 0)) is True
    
    # Sabato 2026-12-12 22:00 -> False (sabato non è nei giorni [0,1,2,3,4], e venerdì non è il giorno precedente di sabato? No, venerdì è il giorno precedente. Ma la pausa è 21:30-07:00. Sabato 22:00 è dopo le 07:00. Quindi False)
    # g=5 (sabato). g non è in giorni. (g-1)%7 = 4 (venerdì) è in giorni. Ma t=1320 (22:00) non è < a=420 (07:00). Quindi False.
    assert in_pausa(regole, datetime(2026, 12, 12, 22, 0)) is False


def test_in_pausa_regola_sabato_pomeriggio():
    regola = {'giorni': [5], 'da': '14:00', 'a': '16:00'}
    regole = [regola]
    
    # Sabato 2026-12-12 15:00 -> True
    assert in_pausa(regole, datetime(2026, 12, 12, 15, 0)) is True
    
    # Sabato 2026-12-12 16:00 -> False
    assert in_pausa(regole, datetime(2026, 12, 12, 16, 0)) is False


def test_in_pausa_regola_domenica_tutto_il_giorno():
    regola = {'giorni': [6], 'da': '00:00', 'a': '00:00'}
    regole = [regola]
    
    # Domenica 2026-12-13 12:00 -> True
    assert in_pausa(regole, datetime(2026, 12, 13, 12, 0)) is True
    
    # Lunedì 2026-12-14 12:00 -> False
    assert in_pausa(regole, datetime(2026, 12, 14, 12, 0)) is False


def test_valida_orari_ok():
    regole = [{'giorni': [4, 0, 0], 'da': '10:00', 'a': '12:00'}]
    risultato = valida_orari(regole)
    assert risultato == [{'giorni': [0, 4], 'da': '10:00', 'a': '12:00'}]


def test_valida_orari_errore_giorni_vuoti():
    regole = [{'giorni': [], 'da': '10:00', 'a': '12:00'}]
    with pytest.raises(ErroreAzione):
        valida_orari(regole)


def test_valida_orari_errore_giorno_7():
    regole = [{'giorni': [7], 'da': '10:00', 'a': '12:00'}]
    with pytest.raises(ErroreAzione):
        valida_orari(regole)


def test_valida_orari_errore_ora_24_00():
    regole = [{'giorni': [0], 'da': '24:00', 'a': '12:00'}]
    with pytest.raises(ErroreAzione):
        valida_orari(regole)


def test_valida_orari_errore_ora_7_00():
    regole = [{'giorni': [0], 'da': '7:00', 'a': '12:00'}]
    with pytest.raises(ErroreAzione):
        valida_orari(regole)


def test_valida_orari_errore_troppe_regole():
    regole = [{'giorni': [0], 'da': '10:00', 'a': '12:00'}] * 15
    with pytest.raises(ErroreAzione):
        valida_orari(regole)


def test_valida_servizi_ok():
    servizi = ['youtube', 'tiktok', 'youtube']
    risultato = valida_servizi(servizi)
    assert risultato == ['tiktok', 'youtube']


def test_valida_servizi_errore_nome_invalido():
    servizi = ['You Tube']
    with pytest.raises(ErroreAzione):
        valida_servizi(servizi)


def test_valida_servizi_errore_non_noto():
    servizi = ['facebook']
    noti = {'youtube'}
    with pytest.raises(ErroreAzione):
        valida_servizi(servizi, noti)


def test_descrivi_orari_lun_ven():
    regole = [{'giorni': [0, 1, 2, 3, 4], 'da': '21:30', 'a': '07:00'}]
    assert descrivi_orari(regole) == 'lun-ven 21:30-07:00'


def test_descrivi_orari_tutti_i_giorni():
    regole = [{'giorni': [0, 1, 2, 3, 4, 5, 6], 'da': '00:00', 'a': '23:59'}]
    assert 'tutti i giorni' in descrivi_orari(regole)


def test_client_adguard_protezione_attiva():
    d = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.20', True, ['tiktok'])
    assert d['name'] == 'owlnest aa:bb:cc:dd:ee:ff'
    assert d['ids'] == ['192.168.50.20']
    assert d['use_global_settings'] is False
    assert d['parental_enabled'] is True
    assert d['use_global_blocked_services'] is False


def test_client_adguard_protezione_disattiva():
    d = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.20', False, [])
    assert d['use_global_settings'] is True
    assert d['use_global_blocked_services'] is True


def test_uguali_adguard_uguali():
    d = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.20', True, ['tiktok'])
    assert uguali_adguard(d, d) is True


def test_uguali_adguard_diversi_ids():
    d1 = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.20', True, ['tiktok'])
    d2 = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.21', True, ['tiktok'])
    assert uguali_adguard(d1, d2) is False


def test_uguali_adguard_diversi_servizi():
    d1 = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.20', True, ['tiktok'])
    d2 = client_adguard('aa:bb:cc:dd:ee:ff', '192.168.50.20', True, ['youtube'])
    assert uguali_adguard(d1, d2) is False


def test_script_installa_ap():
    script = script_installa_ap(
        url_hub='https://h',
        token='TOK',
        acl_json='{}',
        hub_user='hub',
        hub_password='pw x',
        openwisp_url='https://o',
        shared_secret='s3',
        ca_pem='-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n',
        firmware_sh='#!/bin/sh\necho FW\n'
    )
    assert 'echo FW' in script and '/etc/owlnest/firmware.sh' in script
    assert 'https://h/ap/registrato/TOK' in script
    assert "verify_ssl='1'" in script and "verify_ssl='0'" not in script
    assert 'AAA' in script and '--no-check-certificate' not in script
    assert "'pw x'" in script
    assert script.startswith('#!/bin/sh')
