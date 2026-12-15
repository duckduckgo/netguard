"""App steps shared by proofs: each handles an app quirk once. Add one when a second proof needs it."""
import time

from .core import APP_ID, Error
from .harness import matches


def fresh_start(android):
    """Clears the app's data: no onboarding done, AppTP off."""
    android.shell("pm", "clear", APP_ID)


def open_settings(android):
    """From the browser, the app's Settings screen."""
    # The browser opens with the omnibar focused and the keyboard up. Depending on the omnibar variant the menu button
    # is the browser toolbar's or the native input widget's.
    android.hide_keyboard()
    menu = r"id=/:id\/(browserMenuImageView|inputModeWidgetNavMenu)$/"
    # The app may first ask to be the default browser (e.g. after a snapshot load moves the clock forward) or offer to
    # handle cookie pop-ups, one after the other; each is dismissed.
    prompts = ["id=defaultBrowserBottomSheetDialogGhostButton", "id=cookiePopupOptInDeclineButton"]
    for _ in prompts:
        shown = android.wait_for(menu, *prompts, timeout=30)
        if shown not in prompts:
            break
        android.tap(shown)
    android.tap(menu, wait=30)
    android.tap("text=/^Settings$/", first=True)


def enable_apptp(android):
    """Turns AppTP on through onboarding (wipes app data), with verbose AppTP and netguard logs."""
    android.shell("pm", "clear", APP_ID)
    android.launch()
    # 16 KB page-size emulators warn that the app's native libraries aren't 16 KB aligned.
    returning = r"id=/:id\/secondaryCta$/,text=been here before"
    if android.wait_for(returning, "text=16 KB compatible", timeout=30) == "text=16 KB compatible":
        android.tap("text=/^OK$/")
    # The returning user's path, not the debug build's Skip Onboarding button, which is sometimes missing.
    android.tap(returning, wait=30)
    android.tap(r"id=/:id\/primaryCta$/,text=Start Browsing", wait=30)
    open_settings(android)
    enable_apptp_from_settings(android)


def enable_apptp_from_settings(android):
    """From Settings, turns AppTP on (through its onboarding the first time), keeping the app's data (and NetP, if
    it's on)."""
    _allow_vpn(android)
    android.scroll_to("text=/^App Tracking Protection$/")
    android.tap("text=/^App Tracking Protection$/")
    onboarding, switch = "id=onboarding_next_cta", "id=deviceShieldTrackerSwitch"
    # Once AppTP has been onboarded (it stays in the app's data, e.g. in a snapshot), its screen opens with a switch,
    # which may already be on: tapping it then would turn AppTP off.
    if android.wait_for(onboarding, switch, timeout=30) == switch:
        if not any("CHECKED" in node.get("state", []) for node in android.layout() if matches(switch, node)):
            android.tap(switch)
    else:
        # The onboarding pages share one call-to-action button: Continue, Continue, then Enable.
        for label in ("Continue", "Continue", "Enable App Tracking Protection"):
            android.tap(f"{onboarding},text=/^{label}$/")
            time.sleep(1)  # the pager animates: don't tap the next page's button before it's the one on screen
        # Android's VPN permission dialog, if _allow_vpn didn't take.
        enabled = "text=Good news! App Tracking Protection is now enabled"
        if android.wait_for("text=/^OK$/", enabled, timeout=30) == "text=/^OK$/":
            android.tap("text=/^OK$/")
        if not android.wait_for(enabled, timeout=30):
            raise Error("AppTP's onboarding didn't end on its enabled screen; see ui.log")
        android.tap("text=/^Got it!$/")
    android.broadcast("logging", turn="on")
    time.sleep(3)  # the broadcast restarts the VPN: let the old tunnel go down first
    _wait_for_tunnel(android, "AppTP's tunnel didn't come up")


def enable_netp(android):
    """Turns NetP on from its screen (Settings > VPN), ending back on Settings. Needs a signed-in subscription: a proof
    that calls it sets SNAPSHOT = "netp-signed-in"."""
    _allow_vpn(android)
    android.launch()
    open_settings(android)
    if not android.wait_for("text=/^VPN$/", timeout=10):
        raise Error("Settings has no VPN entry: the app isn't signed in to a subscription with the VPN. Sign in again "
                    "and save the snapshot (features/wireguard-netp.md)")
    android.tap("text=/^VPN$/")
    android.tap("id=trailingSwitch")   # the switch in the "VPN" row (netp_toggle)
    # Android's VPN permission dialog, if _allow_vpn didn't take.
    if android.wait_for("text=/^OK$/", timeout=5):
        android.tap("text=/^OK$/")
    _wait_for_tunnel(android, "NetP's tunnel didn't come up")
    android.key("back")


def _allow_vpn(android):
    """Approves the app's VPN permission up front, so Android doesn't ask. On some phones (a Pixel 8 Pro on Android 16)
    the tap on the dialog's OK doesn't take and the VPN stays off. Where the shell may not change app ops, the dialog
    is the fallback. `restore` puts the permission back as it was."""
    android.shell("appops", "set", APP_ID, "ACTIVATE_VPN", "allow", check=False)


def _wait_for_tunnel(android, why):
    deadline = time.time() + 30
    while not android.tunnel_up():
        if time.time() > deadline:
            raise Error(why)
        time.sleep(1)
