"""Prepare OpenWISP for owlnest. Idempotent: run it again to repair or update.

Run inside the OpenWISP dashboard container (docker-openwisp):

    docker compose exec -T -e OWLNEST_ORG=default dashboard python manage.py shell < setup_openwisp.py

It creates or updates:
  - template "owlnest Wi-Fi" (main network on radio0 = 2.4 GHz and radio1 = 5 GHz, 802.11r/k/v)
  - template "owlnest Guest" (isolated guest network 192.168.60.0/24 with NAT on each AP)
  - device group "owlnest Wi-Fi" with the Wi-Fi template; SSID and passwords live in its context
  - permission groups "Read only (owlnest)" (all view_*) and "Wi-Fi (owlnest)" (change_device, change_devicegroup,
    add/change/delete_template: the networks matrix creates one template per network)
  - user "owlnest" (staff, admin of the organisation, in both groups) and its API token, printed at the end

Environment: OWLNEST_ORG (organisation slug, default "default"), OWLNEST_OW_GROUP, OWLNEST_OW_GUEST_TEMPLATE,
OWLNEST_OW_USER (default "owlnest"), OWLNEST_SSID (default "owlnest"), OWLNEST_GUEST_SSID (default "guests").
Passwords for the two networks are generated at random the first time; change them from owlnest.
"""
import json
import os
import secrets

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.cache import cache
from openwisp_controller.config.models import DeviceGroup, Template
from openwisp_users.models import Organization, OrganizationUser
from rest_framework.authtoken.models import Token

ORG = os.environ.get("OWLNEST_ORG", "default")
GROUP = os.environ.get("OWLNEST_OW_GROUP", "owlnest Wi-Fi")
T_WIFI = GROUP
T_GUEST = os.environ.get("OWLNEST_OW_GUEST_TEMPLATE", "owlnest Guest")
USER = os.environ.get("OWLNEST_OW_USER", "owlnest")

TEMPLATES = json.loads(r"""
{
 "wifi": {
  "interfaces": [
   {
    "name": "owlnest2g",
    "type": "wireless",
    "wireless": {
     "mode": "access_point",
     "ssid": "{{ owlnest_ssid }}",
     "radio": "radio0",
     "network": [
      "lan"
     ],
     "encryption": {
      "key": "{{ owlnest_wifi_key }}",
      "cipher": "ccmp",
      "protocol": "wpa2_personal"
     },
     "ft_over_ds": false,
     "ieee80211k": "1",
     "ieee80211r": false,
     "bss_transition": "1",
     "mobility_domain": "4e48",
     "ft_psk_generate_local": true
    }
   },
   {
    "name": "owlnest5g",
    "type": "wireless",
    "wireless": {
     "mode": "access_point",
     "ssid": "{{ owlnest_ssid }}",
     "radio": "radio1",
     "network": [
      "lan"
     ],
     "encryption": {
      "key": "{{ owlnest_wifi_key }}",
      "cipher": "ccmp",
      "protocol": "wpa2_personal"
     },
     "ft_over_ds": false,
     "ieee80211k": "1",
     "ieee80211r": false,
     "bss_transition": "1",
     "mobility_domain": "4e48",
     "ft_psk_generate_local": true
    }
   }
  ]
 },
 "guest": {
  "dhcp": [
   {
    "limit": "150",
    "start": "100",
    "interface": "owl_guest",
    "leasetime": "1h",
    "config_name": "dhcp",
    "dhcp_option": [
     "6,192.168.60.1"
    ],
    "config_value": "owl_guest"
   }
  ],
  "firewall": [
   {
    "name": "owl_guest",
    "input": "REJECT",
    "output": "ACCEPT",
    "forward": "REJECT",
    "network": [
     "owl_guest"
    ],
    "config_name": "zone",
    "config_value": "owl_guest"
   },
   {
    "src": "owl_guest",
    "dest": "lan",
    "config_name": "forwarding",
    "config_value": "owl_guest_lan"
   },
   {
    "src": "owl_guest",
    "name": "owlnest-ospiti-dhcp",
    "proto": "udp",
    "target": "ACCEPT",
    "dest_port": "67-68",
    "config_name": "rule",
    "config_value": "owl_guest_dhcp"
   },
   {
    "src": "owl_guest",
    "name": "owlnest-ospiti-dns",
    "proto": [
     "tcp",
     "udp"
    ],
    "target": "ACCEPT",
    "dest_port": "53",
    "config_name": "rule",
    "config_value": "owl_guest_dns"
   },
   {
    "src": "owl_guest",
    "dest": "lan",
    "name": "owlnest-ospiti-niente-reti-private",
    "proto": "all",
    "target": "REJECT",
    "dest_ip": [
     "192.168.0.0/16",
     "10.0.0.0/8",
     "172.16.0.0/12"
    ],
    "config_name": "rule",
    "config_value": "owl_guest_nolan"
   },
   {
    "src": "lan",
    "name": "owlnest-ospiti-nat",
    "proto": "all",
    "src_ip": "192.168.60.0/24",
    "target": "MASQUERADE",
    "config_name": "nat",
    "config_value": "owl_guest_nat"
   }
  ],
  "interfaces": [
   {
    "name": "owl_guest",
    "type": "bridge",
    "network": "owl_guest",
    "addresses": [
     {
      "mask": 24,
      "proto": "static",
      "family": "ipv4",
      "address": "192.168.60.1"
     }
    ],
    "bridge_members": []
   },
   {
    "name": "owlnestg2g",
    "type": "wireless",
    "wireless": {
     "mode": "access_point",
     "ssid": "{{ owlnest_ospiti_ssid }}",
     "radio": "radio0",
     "isolate": true,
     "network": [
      "owl_guest"
     ],
     "encryption": {
      "key": "{{ owlnest_ospiti_key }}",
      "cipher": "ccmp",
      "protocol": "wpa2_personal"
     }
    }
   },
   {
    "name": "owlnestg5g",
    "type": "wireless",
    "wireless": {
     "mode": "access_point",
     "ssid": "{{ owlnest_ospiti_ssid }}",
     "radio": "radio1",
     "isolate": true,
     "network": [
      "owl_guest"
     ],
     "encryption": {
      "key": "{{ owlnest_ospiti_key }}",
      "cipher": "ccmp",
      "protocol": "wpa2_personal"
     }
    }
   }
  ]
 }
}
""")

org = Organization.objects.get(slug=ORG)


def template(name, config, defaults):
    t, created = Template.objects.get_or_create(name=name, organization=org,
                                                defaults={"backend": "netjsonconfig.OpenWrt", "config": config})
    t.config, t.default_values, t.backend, t.type = config, defaults, "netjsonconfig.OpenWrt", "generic"
    t.full_clean()
    t.save()
    print(("created" if created else "updated"), "template", name)
    return t


wifi = template(T_WIFI, TEMPLATES["wifi"], {"owlnest_ssid": "owlnest", "owlnest_wifi_key": "change-me-now"})
template(T_GUEST, TEMPLATES["guest"], {"owlnest_ospiti_ssid": "guests", "owlnest_ospiti_key": "change-me-now"})

g, created = DeviceGroup.objects.get_or_create(name=GROUP, organization=org, defaults={
    "description": "Access points managed by owlnest (radio0 = 2.4 GHz, radio1 = 5 GHz)"})
ctx = dict(g.context or {})
ctx.setdefault("owlnest_ssid", os.environ.get("OWLNEST_SSID", "owlnest"))
ctx.setdefault("owlnest_wifi_key", secrets.token_urlsafe(12))
ctx.setdefault("owlnest_ospiti_ssid", os.environ.get("OWLNEST_GUEST_SSID", "guests"))
ctx.setdefault("owlnest_ospiti_key", secrets.token_urlsafe(12))
g.context = ctx
g.save()
if not g.templates.filter(pk=wifi.pk).exists():
    g.templates.add(wifi)
print(("created" if created else "updated"), "device group", GROUP)

lettura, _ = Group.objects.get_or_create(name="Read only (owlnest)")
lettura.permissions.set(Permission.objects.filter(codename__startswith="view_"))
scrittura, _ = Group.objects.get_or_create(name="Wi-Fi (owlnest)")
scrittura.permissions.set(Permission.objects.filter(codename__in=["change_device", "change_devicegroup",
                                                        "add_template", "change_template", "delete_template"]))

User = get_user_model()
u, created = User.objects.get_or_create(username=USER, defaults={"email": "", "is_staff": True})
if created:
    u.set_unusable_password()  # API only: no login to the dashboard
u.is_staff = True
u.save()
u.groups.add(lettura, scrittura)
ou, _ = OrganizationUser.objects.get_or_create(user=u, organization=org)
ou.is_admin = True  # the OpenWISP REST API requires organisation admins
ou.save()
cache.delete(f"user_{u.pk}_organizations")
token, _ = Token.objects.get_or_create(user=u)
print()
print("Put this in owlnest's .env (keep it secret):")
print(f"OPENWISP_TOKEN={token.key}")
