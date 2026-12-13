#!/usr/bin/env python3
"""Offline static endpoint recovery and attribution for Android research corpora."""

from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
import concurrent.futures
import csv
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import time
from urllib.parse import unquote_to_bytes
import zipfile
import zlib

TOOL_NAME = "crossrepflow"

ROUTES_ORDER = (
    "RustDesk",
    "RTC/conference",
    "Other Meeting",
    "NFCGate",
    "NFU",
    "Other NFC",
)

MISSING_BUCKETS_ORDER = (
    "E2_ABUSED_PUBLIC_CHANNEL_ONLY",
    "E3_OEM_OR_CPAAS_ONLY",
    "M1_RUNTIME_MANUAL_UI_OR_QR_INPUT",
    "M2_STRONG_CRYPTO_OR_OBFUSCATION",
    "M3_PACKED_DEX_NO_UNENCRYPTED_ENDPOINT",
    "M4_NO_HARDCODED_C2_LOCAL_OR_AOSP_STUB",
)

DEFAULT_SERVER_B_ROOTS = ["dataset/decompiled/meeting", "dataset/decompiled/NFC", "dataset/decompiled"]
DEFAULT_PRIOR_OUT = "results/endpoint_prior"

# ----------------------- Curated TLD / Noise / Domain Classification -----------------------

VALID_TLDS = {
    "com", "net", "org", "cn", "top", "shop", "cc", "vip", "xyz", "icu", "world",
    "club", "online", "site", "store", "click", "live", "info", "biz", "co", "me",
    "io", "app", "dev", "pro", "fun", "work", "tech", "cloud", "space", "win",
    "ltd", "ink", "link", "host", "press", "pw", "la", "tv", "ws", "gg", "ai",
    "im", "run", "today", "life", "zone", "digital", "network", "systems",
    "solutions", "services", "center", "group", "team", "studio", "media",
    "agency", "one", "plus", "red", "blue", "gold", "kim", "loan", "men", "bid",
    "trade", "date", "download", "stream", "gdn", "wang", "xin", "ren", "pub",
    "cyou", "cfd", "sbs", "bond", "quest", "rest", "bar", "buzz", "lat", "lol",
    "mom", "pics", "autos", "boats", "homes", "yachts", "skin", "hair", "beauty",
    "makeup", "monster", "baby", "cam", "ooo", "tel", "mobi", "asia", "name",
    "edu", "gov", "mil", "int", "chat", "video", "call", "meet", "email", "news",
    "wiki", "help", "support", "guide", "tools", "software", "page", "blog",
    "art", "design", "style", "fashion", "fit", "health", "care", "finance",
    "money", "cash", "pay", "bank", "credit", "bet", "game", "games", "casino",
    "poker", "cool", "best", "deals", "sale", "market",
    "uk", "ru", "de", "fr", "jp", "kr", "hk", "tw", "sg", "us", "ca", "au", "nz",
    "in", "br", "mx", "nl", "se", "no", "fi", "dk", "pl", "cz", "sk", "hu", "ro",
    "bg", "ch", "at", "be", "it", "es", "pt", "gr", "ie", "il", "tr", "ir", "sa",
    "ae", "qa", "pk", "bd", "vn", "th", "id", "my", "ph", "kz", "ua", "by", "su",
    "uz", "kg", "ge", "am", "az", "za", "ng", "ke", "eg", "ma", "ar", "cl", "pe",
    "tk", "ml", "ga", "cf", "gq", "nu", "to", "fm", "sh", "ac", "cx", "st", "vc",
    "bz", "gs", "mn", "li", "lu", "is", "ee", "lv", "lt", "hr", "rs", "si",
}

ABUSED_PUBLIC_SUFFIXES = (
    "api.telegram.org", "t.me", "telegram.org",
    "gitee.com", "raw.githubusercontent.com", "gist.githubusercontent.com",
    "pastebin.com", "paste.ee", "rentry.co", "dpaste.org",
    "bspapp.com", "cdn.bspapp.com", "api.bspapp.com", "api.next.bspapp.com",
    "hd-bkt.clouddn.com", "clouddn.com", "qiniucdn.com",
    "myqcloud.com", "aliyuncs.com", "bcebos.com", "obs.myhuaweicloud.com",
    "aliyundrive.com", "lanzou", "cowtransfer.com",
    "coppersurfer.tk", "tracker.fastcast.nz", "tracker.openwebtorrent.com",
    "i.ibb.co", "xirsys.com", "apigw-byteplus.com",
)

OEM_OVERLAP_DOMAINS = {
    "vymeet.xuegeba.com", "vytalks.com", "www.vymeet.com", "vymeet.com",
    "hk.vytalk.com", "hk.vytalks.com", "www.onmeet.cn", "onmeet.cn",
    "kaihuibao.com", "www.kaihuibao.com", "kaihuibao.net", "www.kaihuibao.net",
    "doc.kaihuibao.net", "rtc2.kaihuibao.net", "w.kaihuibao.net", "www.kaihuibao.cn",
    "cxhuiyi.cheng-xun.cn", "haoxin.cn", "www.haoxin.cn", "haoxin.live.cn",
    "meeting.tencent.com", "wemeet.qq.com", "1meeting.cn", "andoggy.com",
    "api.dabianbao.com", "api.huixuntong.cn", "api.ruanshitong.cn",
    "join.cloudmeeting.189.cn", "smxol.smxzhcs.cn", "talk.71baomu.com",
    "www.mezoom.cn", "yunshipin.unisk.cn",
}

KNOWN_OEM_CLIENT_PACKAGE_PREFIXES = (
    "com.cisco.webex",
    "com.tencent.wemeet",
    "com.kaihuibao.",
    "com.anydesk.",
    "com.onemeeting.",
    "com.ctsi.cloudmeeting",
    "com.xysl.smartvc",
    "cn.unisk.wohuiyi",
    "com.lc.hx",
    "com.ltyd",
)

# Hard-blocked OS/JVM/Java property prefixes (NEVER valid C2 domains even when decoded/quoted)
HARD_CODE_PROP_PREFIXES = (
    "java.", "javax.", "android.", "androidx.", "kotlin.", "kotlinx.",
    "dalvik.", "sun.", "ro.miui.", "ro.vivo.", "ro.oppo.", "ro.build.",
    "ro.product.", "ro.hardware.", "ro.sf.", "persist.sys.", "sys.oem.",
    "org.jitsi.", "com.android.", "com.google.", "com.tencent.", "com.xiaomi.",
    "com.huawei.", "com.samsung.", "com.hihonor.", "textinputtype.",
)

BENIGN_SDK_SUFFIXES = (
    "w3.org", "xml.org", "xmlpull.org", "schema.org", "json-schema.org",
    "schemas.android.com", "android.com", "google.com", "googleapis.com",
    "googleapis.cn", "gstatic.com", "googlesource.com", "googleusercontent.com",
    "googlecode.com", "chromium.org", "chrome.com", "firebase.com", "firebaseio.com",
    "firebaseapp.com", "crashlytics.com", "app-measurement.com", "doubleclick.net",
    "googlesyndication.com", "googleadservices.com", "google-analytics.com",
    "googletagmanager.com", "apple.com", "icloud.com", "microsoft.com",
    "windows.net", "azure.com", "live.com", "office.com", "bing.com", "msn.com",
    "github.com", "github.io", "gitlab.com", "bitbucket.org", "apache.org",
    "eclipse.org", "mozilla.org", "ietf.org", "unicode.org", "iana.org",
    "openssl.org", "netty.io", "slf4j.org", "projectlombok.org", "adobe.com",
    "creativecommons.org", "opensource.org", "gnu.org", "fsf.org", "kernel.org",
    "linux.org", "debian.org", "ubuntu.com", "flutter.dev", "dart.dev", "pub.dev",
    "kotlinlang.org", "jetbrains.com", "gradle.org", "maven.org", "sonatype.org",
    "npmjs.org", "npmjs.com", "unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com",
    "cloudflare.com", "cloudflare-dns.com", "getbootstrap.com", "jquery.com",
    "vuejs.org", "reactjs.org", "react.dev", "redux.js.org", "popper.js.org",
    "jcip.net", "sourceforge.net", "sf.net", "stackoverflow.com", "wikipedia.org",
    "wikimedia.org", "example.com", "example.org", "example.net", "localhost",
    "localdomain", "invalid", "ntsc.ac.cn", "pool.ntp.org", "time.windows.com",
    "time.apple.com", "digicert.com", "verisign.com", "letsencrypt.org",
    "globalsign.com", "globalsign.net", "sectigo.com", "comodoca.com",
    "comodo.net", "entrust.net", "godaddy.com", "thawte.com", "symantec.com",
    "geotrust.com", "usertrust.com", "identrust.com", "securetrust.com",
    "public-trust.com", "certum.pl", "amazontrust.com", "bouncycastle.org",
    "useplus.org", "purl.org", "gimp.org", "aiim.org", "color.org", "openjsf.org",
    "xposed.info", "exoplayer.dev", "anydesk.com",
    "youtube.com", "youtu.be", "twitter.com", "x.com", "instagram.com",
    "facebook.com", "fb.com", "fb.me", "fbcdn.net", "messenger.com",
    "whatsapp.com", "tiktok.com", "linkedin.com", "reddit.com", "vimeo.com",
    "twitch.tv", "ttvnw.net", "coub.com", "aparat.com", "smpte-ra.org",
    "stripe.com", "paypal.com", "spotify.com", "soundcloud.com", "discord.com",
    "discordapp.com", "slack.com", "zoom.us", "zoom.com", "zoomdev.us",
    "zoomgov.com", "webex.com", "cisco.com", "f-droid.org", "tetaneutral.net",
    "agdsn.de", "fau.de", "gwdg.de", "lysator.liu.se", "fcix.net", "ossplanet.net",
    "dotsrc.org", "opentrackr.org", "leechers-paradise.org", "explodie.org",
    "empire-js.us", "btorrent.xyz", "jabber.org", "prosody.im",
    "igniterealtime.org", "rustdesk.com", "dcloud.io", "dcloud.net.cn", "m3w.cn",
    "hx.dcloud.net.cn", "quilljs.com", "uviewui.com", "element-ui.io",
    "tailwindcss.com", "feross.org", "webrtc.org", "dashif.org", "aomedia.org",
    "videolan.org", "docs.rs", "journeyapps.com", "polyfill.io", "momentjs.com",
    "lodash.com", "axios-http.com", "amap.com", "autonavi.com", "baidu.com",
    "bdstatic.com", "bdimg.com", "umeng.com", "umengcloud.com", "umsns.com",
    "qq.com", "qlogo.cn", "gtimg.cn", "wechat.com", "weixin.qq.com",
    "servicewechat.com", "alipay.com", "alipayobjects.com", "taobao.com",
    "tmall.com", "alibaba.com", "alibaba-inc.com", "alicdn.com", "aliyun.com",
    "tencent.com", "tencent-cloud.com", "tencentcloud.com", "tencentcloudapi.com",
    "woa.com", "qcloud.com", "pvp.net", "wr.pvp.net", "agora.io", "agoraio.cn",
    "agoralab.co", "sd-rtn.com", "shengwang.cn", "zego.im", "zegocloud.com",
    "zego.cn", "netease.im", "netease.com", "163.com", "126.net", "163yun.com",
    "yunxin.163.com", "volcengine.com", "volces.com", "byteplus.com",
    "byteplusapi.com", "bytedance.com", "byteimg.com", "snssdk.com",
    "toutiao.com", "pangle.io", "pglstatp-toutiao.com", "kuaishou.com",
    "kwai.com", "yximgs.com", "getui.com", "getui.net", "igexin.com",
    "jpush.cn", "jiguang.cn", "xiaomi.com", "mi.com", "miui.com", "huawei.com",
    "hicloud.com", "dbankcloud.com", "dbankcloud.cn", "dbankcloud.asia",
    "dbankcdn.com", "harmonyos.com", "heytap.com", "heytapimage.com",
    "oppo.com", "oppomobile.com", "vivo.com.cn", "vivo.com", "meizu.com",
    "flyme.cn", "mob.com", "smssdk.com", "sharesdk.cn", "bmob.cn", "bmobapp.com",
    "bmobcloud.com", "sentry.io", "appsflyer.com", "adjust.com", "branch.io",
    "openinstall.com", "shareinstall.com.cn", "appjiagu.com", "360.cn",
    "qihoo.com", "samsung.com", "samsungapps.com", "unity3d.com", "unity.com",
    "yandex.ru", "yandex.net", "qrserver.com", "ip9.com.cn", "ipip.net",
    "open.cli.im", "tanshuapi.com", "ipify.org", "ip-api.com", "ipinfo.io",
    "sina.com.cn", "weibo.com", "sohu.com", "jd.com", "bing.net", "akamai.net",
    "akamaized.net", "fastly.net", "cloudfront.net", "amazonaws.com",
    "azureedge.net", "appspot.com", "herokuapp.com", "web.app", "p-y.xyz",
    "ruubypay.com", "yitongxing.com", "demo.server.io", "livekit.io", "jitsi.org",
    "meet.jit.si", "daily.co", "pano.video", "cloudroom.com", "rongcloud.cn",
    "ronghub.com", "qiniu.com", "qbox.me", "microsofttranslator.com",
)

PUBLIC_DNS_AND_NOISE_IPS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
    "114.114.114.114", "114.114.115.115", "223.5.5.5", "223.6.6.6",
    "119.29.29.29", "180.76.76.76", "4.2.2.1", "4.2.2.2", "4.2.2.3",
    "208.67.222.222", "208.67.220.220", 
    
}

PACKER_SO_SIGNATURES = (
    ("libjiagu", "360_Jiagu"),
    ("libbaiduprotect", "BaiduProtect"),
    ("libdexhelper", "Bangcle_SecNeo"),
    ("libsecshell", "Bangcle_SecNeo"),
    ("libsecexe", "Bangcle_SecNeo"),
    ("libnqshield", "NetQin_Shield"),
    ("libtup", "Tencent_Legu"),
    ("libshell", "Tencent_Legu"),
    ("libexec", "iJiami"),
    ("libijm", "iJiami"),
    ("libmogosec", "MogoSec"),
    ("libzeus_direct_dex", "Zeus_Packer"),
    ("libdexprotector", "DexProtector"),
    ("libprotectclass", "ProtectClass"),
    ("libkwscmm", "KiwiSec"),
    ("libkdp", "KiwiSec"),
    ("libappguard", "AppGuard"),
    ("libapkprotect", "ApkProtect"),
    ("lib39285efa", "DexShell_39285EFA"),
)

CPAAS_SO_SIGNATURES = (
    ("libagora", "Agora"),
    ("libliteav", "TRTC_TXLiteAV"),
    ("libtx", "TRTC_TXLiteAV"),
    ("libzego", "Zego"),
    ("libvolcengine", "BytePlus_VolcRTC"),
    ("libbyteplus", "BytePlus_VolcRTC"),
    ("libbytertc", "BytePlus_VolcRTC"),
    ("libnertc", "NetEase_NERtc"),
    ("libnrtc", "NetEase_NRTC"),
    ("liblivekit", "LiveKit"),
    ("libpano", "Pano_RTC"),
    ("libwebex", "Cisco_Webex"),
    ("libwme", "Cisco_Webex"),
    ("libcmcrypto", "Cisco_Webex"),
    ("libcryptocisco", "Cisco_Webex"),
    ("libnodemedia", "NodeMedia_RTMP"),
    ("librong", "RongCloud"),
    ("libtquic", "Tencent_Wemeet"),
    ("libzwebservice", "Zoom_SDK"),
)

STOCK_SKIP_SO_PREFIXES = (
    "libflutter", "libc++", "libweex", "libagora", "libliteav", "libtx",
    "libzego", "libvolcengine", "libbyteplus", "libbytertc", "libbytenn",
    "libbmf_", "libbdaudioeffect", "libapmlite", "libnertc", "libnrtc",
    "libne_audio", "librts_network", "libyxbase", "libjingle", "libijk",
    "libav", "libsw", "libimagepipeline", "libgifimage", "libpl_droidsonroids",
    "libnative-filters", "libnative-imagetranscoder", "libstatic-webp",
    "libbugly", "libmmkv", "libbmob", "libnama", "libumeng", "libmicrosoft",
    "librs", "libbreakpad", "libdcblur", "liblamemp3", "libdatastore_shared",
    "libimsdk", "lib39285efa", "libdaily-android", "libyuv", "libh265enc",
    "libfbjni", "libjsi", "libhermes", "libv8", "librtcffmpeg",
    "libtraceroute", "libnoise", "libpangle", "libsdptransform", "libaosl",
    "libvideo_dec", "libvideo_enc", "libscannative", "libimage_processing",
    "libdartjni", "libdownloadproxy", "libtpcore", "libtpthirdparties",
    "libuts-runtime", "libx86bridge", "libjnidispatch", "libusb", "libuvc",
    "liblayanet", "libconscrypt", "libsqlite", "libsqlcipher", "librealm",
    "libcronet", "libmbed", "libssl", "libcrypto", "libboringssl", "libcurl",
    "libopus", "libvpx", "libx264", "libffmpeg", "libopencv", "libncnn",
    "libtensorflow", "libonnx", "libmace", "libpaddle", "libamap", "libbaidu",
    "liblocsdk", "libjcore", "libgetui", "libigexin", "libhms", "libmipush",
    "libwcdb", "libmarsxlog", "libxlog", "libtnet", "libsgmain", "libcrashsdk",
    "libdav1d", "libzbt", "libzdata", "libmsc", "libydvideo", "libbrtccore",
    "libjiagu", "libbaiduprotect", "libdexhelper", "libsecshell", "libsecexe",
    "libnqshield", "libtup", "libshell", "libexec", "libijm", "libmogosec",
    "libzeus_direct_dex", "libdexprotector", "libconceal",
    "libtquic", "libzwebservice", "libadext", "libcmcrypto", "libcryptocisco",
    "libopenh264", "libmlkit_", "libbson-",
)

# NOTE: `sources/com/android/nfc/` is intentionally NOT pruned (fixes NFU|3 blind spot!)
PRUNE_JAVA_PREFIXES = (
    "sources/androidx/", "sources/android/", "sources/kotlin/", "sources/kotlinx/",
    "sources/java/", "sources/javax/", "sources/dalvik/", "sources/sun/",
    "sources/com/google/", "sources/com/squareup/",
    "sources/okhttp3/", "sources/okio/", "sources/retrofit2/", "sources/rx/",
    "sources/io/reactivex/", "sources/org/apache/", "sources/org/json/",
    "sources/org/bouncycastle/", "sources/org/conscrypt/", "sources/org/chromium/",
    "sources/org/slf4j/", "sources/com/facebook/", "sources/com/bumptech/",
    "sources/com/airbnb/", "sources/com/alipay/", "sources/com/amap/",
    "sources/com/autonavi/", "sources/com/baidu/", "sources/com/umeng/",
    "sources/com/igexin/", "sources/com/getui/", "sources/cn/jpush/",
    "sources/cn/jiguang/", "sources/com/xiaomi/", "sources/com/huawei/",
    "sources/com/heytap/", "sources/com/vivo/", "sources/com/meizu/",
    "sources/com/tencent/mm/", "sources/com/tencent/bugly/", "sources/com/tencent/smtt/",
    "sources/com/tencent/tbs/", "sources/com/tencent/open/", "sources/com/tencent/stat/",
    "sources/com/tencent/liteav/", "sources/com/tencent/trtc/", "sources/com/tencent/live2/",
    "sources/com/tencent/imsdk/", "sources/io/agora/", "sources/im/zego/",
    "sources/com/ss/bytertc/", "sources/com/ss/video/", "sources/com/bytedance/realx/",
    "sources/com/netease/lava/", "sources/com/netease/nimlib/", "sources/com/netease/nrtc/",
    "sources/com/mob/", "sources/cn/smssdk/", "sources/cn/sharesdk/",
    "sources/cn/bmob/", "sources/io/flutter/", "sources/io/dcloud/common/",
    "sources/io/dcloud/feature/", "sources/com/taobao/weex/",
    "sources/com/bun/", "sources/com/bytedance/sdk/openadsdk/",
    "sources/com/qq/e/", "sources/com/kwad/", "sources/com/sensorsdata/",
    "sources/com/growingio/", "sources/io/sentry/", "sources/com/appsflyer/",
    "sources/com/ttnet/", "sources/com/ss/android/socialbase/", "sources/io/rong/",
    "sources/com/herewhite/",
)

MEDIA_ASSET_SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".svg",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".mp3", ".mp4", ".wav", ".ogg", ".m4a", ".aac", ".flac", ".avi", ".mkv", ".webm",
    ".pdf", ".zip", ".gz", ".7z", ".rar", ".apk", ".jar", ".aar",
}

TEXT_ASSET_EXTS = {
    ".js", ".mjs", ".json", ".html", ".htm", ".xml", ".txt", ".env",
    ".yaml", ".yml", ".properties", ".ini", ".cfg", ".conf", ".toml", ".dart",
}

ASSET_SKIP_EXACT = {
    "uni-app-view.umd.js", "view.umd.min.js", "uni.webview.1.5.4.js",
    "supplierconfig.json", "google-services.json", "agconnect-services.json",
    "assetmanifest.json", "fontmanifest.json", "notices.z", "notices",
    "license", "license.txt", "third_party_licenses.txt", "emojis.json",
    "city.json", "area.json", "country.json", "regions.json", "pinyin.json",
    "quill.min.js", "quill.js", "echarts.min.js", "vue.min.js", "vue.runtime.min.js",
    "uni-jsframework.js", "uni-jsframework-vue3.js",
}

# ----------------------- Regexes -----------------------

URL_RE = re.compile(
    r"(?i)\b((?:https?|wss?|tcp|ssl|mqtts?|rtmps?)://([A-Za-z0-9._-]{3,120})(?::(\d{1,5}))?(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,180})?)"
)
IPV4_PORT_RE = re.compile(
    r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}):(\d{1,5})(?![0-9])"
)
IPV4_BARE_RE = re.compile(
    r"(?<![0-9A-Za-z_.-])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![0-9A-Za-z_.-])"
)
DOMAIN_PORT_RE = re.compile(
    r"(?<![A-Za-z0-9_/@-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,15}):(\d{2,5})(?![0-9A-Za-z])"
)
SOCKET_HOST_CALL_RE = re.compile(
    r'(?:new\s+(?:SSLSocket|Socket|InetSocketAddress)|\.connect|ServerConnection|NetworkManager)\s*\(\s*(?:[^,;()\n]{0,50},\s*)?"([A-Za-z0-9._-]{4,100})"\s*,\s*(\d{2,5})'
)
PREF_HOST_DEFAULT_RE = re.compile(
    r'(?i)\.getString\s*\(\s*"(?:pref_?)?(?:host|server|server_?host|server_?ip|relay_?host|relay|ip|domain|base_?url|api_?url|ws_?url|socket_?host|address|endpoint)"\s*,\s*"([^"\n]{0,120})"\s*\)'
)
HOST_FIELD_ASSIGN_RE = re.compile(
    r'(?i)\b(?:server_?host|server_?ip|relay_?host|relay_?server|id_?server|rendezvous_?server|api_?server|socket_?host|ws_?host|ws_?url|base_?url|baseUrl|api_?url|apiUrl|photo_?api_?url|upload_?url|c2_?host|host_?url|default_?host|check_?status_?url|tcp_?host|mqtt_?host|host|server)\b["\']?\s*(?:=|:)\s*["\']([A-Za-z0-9.:/_-]{4,160})["\']'
)
NSC_DOMAIN_RE = re.compile(r'<domain\b[^>]*>([^<]{3,120})</domain>', re.I)
PREF_XML_TAG_RE = re.compile(r'<[A-Za-z0-9_.]*Preference\b([^>]{10,600})>', re.S | re.I)
XML_ATTR_KEY_RE = re.compile(r'android:key="([^"]+)"', re.I)
XML_ATTR_DEF_RE = re.compile(r'android:defaultValue="([^"]*)"', re.I)
MANIFEST_DATA_HOST_RE = re.compile(r'<data\b[^>]*\bandroid:host="([^"]{4,100})"', re.I)
MANIFEST_META_RE = re.compile(
    r'<meta-data\b[^>]*?(?:android:name="([^"]+)"[^>]*?android:value="([^"]+)"|'
    r'android:value="([^"]+)"[^>]*?android:name="([^"]+)")', re.S
)
MANIFEST_PKG_RE = re.compile(r'<manifest\b[^>]*\bpackage="([^"]+)"')
STRING_XML_RE = re.compile(r'<string\b[^>]*\bname="([^"]+)"[^>]*>([^<]{3,220})</string>')

B64_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9+/=])((?:aHR0cDov|aHR0cHM6|d3M6Ly8|d3NzOi8v|dGNwOi8v|eyJob3N0)[A-Za-z0-9+/=_-]{8,220})(?![A-Za-z0-9+/=])")
B64_REV_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/=_-]{10,220}(?:0N3boJye|z9FZpJye|6MHc0RHa|voDc0RHa|v8iOzN3d|8yL6M3d))(?![A-Za-z0-9+/=])")
B64_CALL_RE = re.compile(r'(?:Base64\.decode|atob|base64Decode)\s*\(\s*["\']([A-Za-z0-9+/=_-]{12,240})["\']')
HEX_URL_RE = re.compile(r"(?i)(?<![0-9a-f])((?:687474703a2f2f|68747470733a2f2f|77733a2f2f|7773733a2f2f)[0-9a-f]{8,240})(?![0-9a-f])")
REV_URL_RE = re.compile(r'(?i)["\']([A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%-]{6,140}//:(?:sptth|ptth|ssw|sw))["\']')
STR_CONCAT_URL_RE = re.compile(r'(?i)["\']((?:https?|wss?|tcp)://)["\']\s*\+\s*["\']([A-Za-z0-9._-]{4,100})["\']')
NPSTRINGFOG_KEY_RE = re.compile(r'(?:KEY|key)\s*=\s*"([^"\n]{2,64})"')
NPSTRINGFOG_CALL_RE = re.compile(r'NPStringFog\.decode\s*\(\s*"([0-9a-fA-F]{8,240})"\s*\)')

STRONG_CRYPTO_RE = re.compile(
    r'(?i)(?:Cipher\.getInstance\s*\(\s*"(?:AES|DES|DESede|RC4|RSA|Blowfish)[^"]*"|'
    r'new\s+SecretKeySpec\s*\(|PBKDF2WithHmacSHA1|CryptoJS\.AES\.decrypt|aesDecrypt|decryptAES|'
    r'javax\.crypto\.Cipher|StringFog\.decrypt|NPStringFog\.decode|DecryptString\.decrypt)'
)
MANUAL_UI_INPUT_RE = re.compile(
    r'(?i)(?:EditTextPreference|pref_host|et_host|et_server|et_ip|input_host|input_server|'
    r'server_address|zxing|BarcodeScanner|IntentIntegrator|scanQR|qr_code|room_code)'
)
VERSION_NOISE_CTX_RE = re.compile(
    r"(?i)(?:version|ver\b|sdk|oid|pkcs|rfc\s*\d|chrome/|mozilla/|webkit/|android\s+\d|"
    r"copyright|apache|openssl|llvm|clang|googlesource|bundleVersion|api_level|"
    r"gradle|proguard|dalvik|build_id|lib[a-z0-9_-]+\.so|schema|xmlns)"
)
TOKEN_REDACT_RE = re.compile(
    r'(?i)\b(sharedToken|token|secret|password|apikey|api_key|appSecret|botToken)\s*(:=|=|:)\s*([^\s,;\'"}\n]{6,120})'
)
TG_BOT_TOKEN_RE = re.compile(r'\b\d{8,12}:[A-Za-z0-9_-]{30,50}\b')
UUID_RE = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')
BIDI_CTRL_RE = re.compile(r'[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]')

# ----------------------- External cohort and audit data -----------------------


_AUDIT_CACHE: dict | None = None


def load_audit() -> dict:
    global _AUDIT_CACHE
    if _AUDIT_CACHE is None:
        path = os.environ.get("CROSSREPFLOW_AUDIT")
        if not path:
            raise RuntimeError("Supply --audit with the corresponding research audit JSON.")
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for key in ("roster", "excluded_hashes", "e2_hashes", "e3_hashes", "u_pending_non_yun_hashes"):
            if not isinstance(data.get(key), list):
                raise ValueError(f"Invalid audit field: {key}")
        if "prior_verified_apks" not in data:
            data["prior_verified_apks"] = data.get("v6_verified_new_apks")
        if not isinstance(data.get("prior_verified_apks"), dict):
            raise ValueError("Invalid audit field: prior_verified_apks")
        if len(data["roster"]) != 2122 or any(not isinstance(row, list) or len(row) != 10 for row in data["roster"]):
            raise ValueError("Expected the 2,122-sample cohort roster with ten fields per row.")
        if len({row[0] for row in data["roster"]}) != len(data["roster"]):
            raise ValueError("Duplicate sample identifiers in audit roster.")
        data["excluded_hashes_set"] = set(data["excluded_hashes"])
        data["e2_hashes_set"] = set(data["e2_hashes"])
        data["e3_hashes_set"] = set(data["e3_hashes"])
        data["u_pending_non_yun_set"] = set(data["u_pending_non_yun_hashes"])
        _AUDIT_CACHE = data
    return _AUDIT_CACHE


# ----------------------- Hygiene, Masking & Classification Helpers -----------------------

def sha_str(s: str) -> str:
    return sha256(s.encode("utf-8", errors="ignore")).hexdigest()


def mask_ipv4(ip: str) -> str:
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.xxx" if len(parts) == 4 else ip


def slash24_of(ip: str) -> str:
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 else ""


def is_valid_public_ipv4(ip: str) -> bool:
    if ip in PUBLIC_DNS_AND_NOISE_IPS or sha_str(ip) in (_AUDIT_CACHE or {}).get("extra_noise_ip_hashes", []):
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return False
    try:
        obj = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if not obj.is_global:
        return False
    if (
        obj.is_private or obj.is_loopback or obj.is_multicast
        or obj.is_reserved or obj.is_link_local or obj.is_unspecified
    ):
        return False
    a, b, c, _d = (int(x) for x in parts)
    if a == 100 and 64 <= b <= 127:
        return False
    # Reject tiny version-like quads (e.g., 2.30.0.1, 4.2.80.1, 1.0.0.57)
    if a <= 9 and (b <= 35 and (c <= 20 or c == 80)):
        return False
    if (a, b) in {(1, 2), (1, 3), (2, 5), (2, 16)}:
        return False
    return True


def sanitize_snippet(snip: str, max_len: int = 240) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", snip)
    s = re.sub(r"\s+", " ", s).strip()
    s = TOKEN_REDACT_RE.sub(r"\1\2<REDACTED>", s)
    s = TG_BOT_TOKEN_RE.sub("<REDACTED_TG_TOKEN>", s)
    s = UUID_RE.sub("<REDACTED_UUID>", s)

    def _m(m: re.Match) -> str:
        ip = m.group(0)
        return mask_ipv4(ip) if is_valid_public_ipv4(ip) else ip

    s = IPV4_BARE_RE.sub(_m, s)
    return s[:max_len] + ("..." if len(s) > max_len else "")


def classify_domain(dom: str, from_url: bool = False) -> str | None:
    d = dom.strip().lower().rstrip(".")
    if not d or len(d) < 4 or len(d) > 120 or ".." in d or "/" in d or " " in d:
        return None
    if re.fullmatch(r"[0-9.]+", d):
        return None
    # Hard-reject JVM/Android/OS property strings & system package identifiers unconditionally!
    if d.startswith(HARD_CODE_PROP_PREFIXES):
        return None
    labels = d.split(".")
    if len(labels) < 2:
        return None
    tld = labels[-1]
    if tld not in VALID_TLDS:
        return None
    if tld in ("name", "date", "call", "run", "stream", "email", "id") and len(labels) >= 3 and labels[0] in (
        "java", "javax", "android", "androidx", "ro", "sys", "persist", "kotlinx", "kotlin", "textinputtype", "user", "os"
    ):
        return None
    if tld in ("cc", "pro", "sh", "pl", "py", "rs", "md", "in", "la", "so", "am", "io", "at", "to", "me", "co", "name", "date", "info"):
        if len(labels) == 2 and (
            "_" in labels[0]
            or labels[0] in (
                "main", "test", "init", "util", "utils", "core", "base", "index",
                "app", "config", "common", "helper", "string", "client", "server",
                "socket", "network", "jni", "native", "android", "flutter", "rust",
                "build", "proguard", "this", "self", "super", "class", "object",
                "os", "user", "vm", "version", "textinputtype",
            )
        ):
            return None
    if not from_url and len(labels) >= 3 and labels[0] in (
        "com", "org", "io", "net", "cn", "de", "uk", "ru", "jp", "kr",
        "android", "androidx", "java", "javax", "kotlin", "kotlinx",
        "flutter", "dart", "okhttp3", "retrofit2", "ro", "sys",
    ):
        return None
    if any(not l or len(l) > 63 or l.startswith("-") or l.endswith("-") or "_" in l for l in labels):
        return None
    if d in OEM_OVERLAP_DOMAINS or any(d.endswith("." + x) for x in OEM_OVERLAP_DOMAINS):
        return "OEM_OVERLAP"
    for ab in ABUSED_PUBLIC_SUFFIXES:
        if d == ab or d.endswith("." + ab) or (ab == "lanzou" and "lanzou" in d):
            return "ABUSED_PUBLIC_RELAY"
    for bn in BENIGN_SDK_SUFFIXES:
        if d == bn or d.endswith("." + bn):
            return None
    return "C2_CUSTOM_HOST"


def read_bytes_safely(p: Path, max_bytes: int) -> bytes | None:
    try:
        st = p.stat()
        if st.st_size <= 0 or st.st_size > max_bytes:
            return None
        return p.read_bytes()
    except OSError:
        return None


def decode_text_file(raw: bytes) -> str:
    if not raw:
        return ""
    if b"\x00" in raw[:2048]:
        return ""
    try:
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        return raw.decode("latin1", errors="ignore")


def record_endpoint(
    ep_bucket: dict,
    host_raw: str,
    layer: str,
    rule: str,
    rel_file: str,
    snippet: str,
    port: str = "",
    from_url: bool = False,
    high_trust_channel: bool = False,
    decrypted_meta: dict | None = None,
) -> None:
    audit = load_audit()
    h = host_raw.strip().lower().rstrip(".,;:/")
    if not h:
        return
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", h):
        if not is_valid_public_ipv4(h):
            return
        kind = "ipv4"
        cat = "C2_CUSTOM_HOST"
        display = mask_ipv4(h)
        s24 = slash24_of(h)
    else:
        cat = classify_domain(h, from_url=from_url)
        if not cat:
            return
        kind = "domain"
        display = h
        s24 = ""

    hsha = sha_str(h)
    if hsha in audit["excluded_hashes_set"]:
        return
    if hsha in audit["e2_hashes_set"]:
        cat = "ABUSED_PUBLIC_RELAY"
    elif hsha in audit["e3_hashes_set"]:
        cat = "OEM_OVERLAP"
    if cat == "C2_CUSTOM_HOST" and hsha in audit["u_pending_non_yun_set"] and not high_trust_channel:
        return

    key = (cat, kind, h)
    rec = ep_bucket.get(key)
    if rec is None:
        rec = {
            "category": cat,
            "host_kind": kind,
            "host_norm": h,
            "display_host": display,
            "host_sha256": hsha,
            "slash24": s24,
            "layers": [],
            "rules": [],
            "ports": [],
            "evidence": [],
            "high_trust": high_trust_channel,
            "decrypted_meta": decrypted_meta or {},
        }
        ep_bucket[key] = rec
    else:
        if high_trust_channel:
            rec["high_trust"] = True
        if decrypted_meta and not rec["decrypted_meta"]:
            rec["decrypted_meta"] = decrypted_meta

    if layer not in rec["layers"]:
        rec["layers"].append(layer)
    if rule not in rec["rules"]:
        rec["rules"].append(rule)
    if port and port.isdigit() and 1 <= int(port) <= 65535 and port not in rec["ports"]:
        rec["ports"].append(port)
    if len(rec["evidence"]) < 4:
        rec["evidence"].append({
            "layer": layer,
            "rule": rule,
            "file": rel_file,
            "snippet": sanitize_snippet(snippet, 220),
        })


# ----------------------- BREAKTHROUGH A: Native libapp.so XOR Decryptor -----------------------

KV_CONFIG_CRIBS = (
    b"host:=", b"port:=", b"mode:=", b"tls:=",
    b"sharedToken:=", b"reader:=", b"uniqueID:=", b"ttd:=",
)
KV_EXPECTED_KEYS = {"host", "port", "sharedtoken", "tls", "mode", "reader", "uniqueid", "ttd", "server", "url"}


def parse_elf_rodata_slices(so_bytes: bytes) -> list[bytes]:
    slices: list[bytes] = []
    if len(so_bytes) < 64 or so_bytes[:4] != b"\x7fELF":
        return [so_bytes]
    ei_class = so_bytes[4]
    ei_data = so_bytes[5]
    end = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:
            e_shoff = struct.unpack_from(end + "Q", so_bytes, 40)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", so_bytes, 58)
            if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
                return [so_bytes]
            shstr_off = e_shoff + e_shstrndx * e_shentsize
            str_file_off, str_size = struct.unpack_from(end + "QQ", so_bytes, shstr_off + 24)
            shstrtab = so_bytes[str_file_off:str_file_off + str_size]
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh_name = struct.unpack_from(end + "I", so_bytes, off)[0]
                sec_off, sec_size = struct.unpack_from(end + "QQ", so_bytes, off + 24)
                z = shstrtab.find(b"\x00", sh_name)
                name = shstrtab[sh_name:z].decode("ascii", errors="ignore") if z != -1 else ""
                if name in (".rodata", ".data.rel.ro", ".data") and 32 <= sec_size <= 20 * 1024 * 1024:
                    slices.append(so_bytes[sec_off:sec_off + sec_size])
        elif ei_class == 1:
            e_shoff = struct.unpack_from(end + "I", so_bytes, 32)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", so_bytes, 46)
            if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
                return [so_bytes]
            shstr_off = e_shoff + e_shstrndx * e_shentsize
            str_file_off, str_size = struct.unpack_from(end + "II", so_bytes, shstr_off + 16)
            shstrtab = so_bytes[str_file_off:str_file_off + str_size]
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh_name = struct.unpack_from(end + "I", so_bytes, off)[0]
                sec_off, sec_size = struct.unpack_from(end + "II", so_bytes, off + 16)
                z = shstrtab.find(b"\x00", sh_name)
                name = shstrtab[sh_name:z].decode("ascii", errors="ignore") if z != -1 else ""
                if name in (".rodata", ".data.rel.ro", ".data") and 32 <= sec_size <= 20 * 1024 * 1024:
                    slices.append(so_bytes[sec_off:sec_off + sec_size])
    except Exception:
        pass
    if not slices:
        slices.append(so_bytes)
    return slices


def parse_kv_config_text(text: str) -> dict[str, str] | None:
    if not text or len(text) < 10:
        return None
    printable = sum(32 <= ord(c) < 127 or c in ("\n", "\r", "\t") for c in text)
    if printable / len(text) < 0.92:
        return None
    kv: dict[str, str] = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        if ":=" in ln:
            k, v = ln.split(":=", 1)
            kv[k.strip()] = v.strip()
        elif "=" in ln and len(ln.split("=", 1)[0].strip()) <= 24:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    lower_keys = {k.lower() for k in kv}
    if len(lower_keys & KV_EXPECTED_KEYS) >= 2:
        return kv
    if "host" in lower_keys and len(kv.get("host", kv.get("HOST", ""))) >= 4:
        return kv
    return None


def _xor_decrypt_32(ct: bytes, key32: bytes) -> str | None:
    if len(key32) != 32:
        return None
    pt = bytes(b ^ key32[i & 31] for i, b in enumerate(ct))
    try:
        return pt.decode("ascii")
    except UnicodeDecodeError:
        try:
            return pt.decode("utf-8")
        except UnicodeDecodeError:
            return None


def _extract_x509_certs_from_bytes(blob: bytes) -> list[bytes]:
    certs: list[bytes] = []
    idx = 0
    n = len(blob)
    while idx < n - 8:
        pos = blob.find(b"\x30\x82", idx)
        if pos == -1 or pos + 8 > n:
            break
        if blob[pos + 4:pos + 6] == b"\x30\x82":
            total_len = 4 + ((blob[pos + 2] << 8) | blob[pos + 3])
            if 200 <= total_len <= 16384 and pos + total_len <= n:
                certs.append(blob[pos:pos + total_len])
                idx = pos + total_len
                continue
        idx = pos + 2
    return certs


def decrypt_native_xor_config(
    ct_bytes: bytes,
    rodata_slices: list[bytes],
    cert_blobs: list[bytes] | None = None,
) -> tuple[dict[str, str], str, str] | None:
    if len(ct_bytes) < 12:
        return None

    # Tier 1: Known-plaintext crib search across .rodata
    for mask_group in ((0x5A, 0x00), tuple(m for m in range(1, 256) if m != 0x5A)):
        for crib in KV_CONFIG_CRIBS:
            clen = len(crib)
            if len(ct_bytes) < clen:
                continue
            k_part = bytes(ct_bytes[i] ^ crib[i] for i in range(clen))
            for m in mask_group:
                needle = bytes(b ^ m for b in k_part) if m else k_part
                for rd in rodata_slices:
                    start = 0
                    while True:
                        pos = rd.find(needle, start)
                        if pos == -1:
                            break
                        if pos + 32 <= len(rd):
                            raw_k = rd[pos:pos + 32]
                            key32 = bytes(b ^ m for b in raw_k) if m else raw_k
                            pt = _xor_decrypt_32(ct_bytes, key32)
                            if pt:
                                kv = parse_kv_config_text(pt)
                                if kv:
                                    return kv, pt, f"tier1_rodata_crib_mask_0x{m:02x}"
                        start = pos + 1

    # Tier 2: X.509 DER anchor backtrack
    priority_deltas = (48, 32, 64, 40, 44, 52, 56, 60, 72, 80, 96, 112, 128)
    for rd in rodata_slices:
        idx = 0
        n = len(rd)
        while idx < n - 8:
            pos = rd.find(b"\x30\x82", idx)
            if pos == -1 or pos + 6 > n:
                break
            if rd[pos + 4:pos + 6] == b"\x30\x82":
                seen_off = set()
                for delta in list(priority_deltas) + list(range(32, 164, 4)):
                    off = pos - delta
                    if off < 0 or off + 32 > n or off in seen_off:
                        continue
                    seen_off.add(off)
                    raw_k = rd[off:off + 32]
                    if raw_k.count(0) > 16:
                        continue
                    for m in (0x5A, 0x00):
                        key32 = bytes(b ^ m for b in raw_k) if m else raw_k
                        pt = _xor_decrypt_32(ct_bytes, key32)
                        if pt:
                            kv = parse_kv_config_text(pt)
                            if kv:
                                return kv, pt, f"tier2_der_anchor_d{delta}_mask_0x{m:02x}"
                for delta in (48, 32, 64):
                    off = pos - delta
                    if off < 0 or off + 32 > n:
                        continue
                    raw_k = rd[off:off + 32]
                    if raw_k.count(0) > 16:
                        continue
                    for m in range(1, 256):
                        if m == 0x5A:
                            continue
                        key32 = bytes(b ^ m for b in raw_k)
                        pt = _xor_decrypt_32(ct_bytes, key32)
                        if pt:
                            kv = parse_kv_config_text(pt)
                            if kv:
                                return kv, pt, f"tier2_der_anchor_d{delta}_mask_0x{m:02x}"
            idx = pos + 2

    # Tier 3: Certificate SHA-256 (myapi.der / META-INF/*.RSA|DSA|EC / DER inside .rodata)
    all_certs: list[bytes] = []
    if cert_blobs:
        for cb in cert_blobs:
            if cb.startswith(b"\x30\x82") and len(cb) <= 16384:
                all_certs.append(cb)
            all_certs.extend(_extract_x509_certs_from_bytes(cb))
    for rd in rodata_slices:
        all_certs.extend(_extract_x509_certs_from_bytes(rd))
    seen_digests = set()
    for cert in all_certs:
        dig = sha256(cert).digest()
        if dig in seen_digests:
            continue
        seen_digests.add(dig)
        for m in (0x00, 0x5A):
            key32 = bytes(b ^ m for b in dig) if m else dig
            pt = _xor_decrypt_32(ct_bytes, key32)
            if pt:
                kv = parse_kv_config_text(pt)
                if kv:
                    return kv, pt, f"tier3_cert_sha256_mask_0x{m:02x}"

    # Tier 4: Zero-padded 32B static buffers in .rodata
    for rd in rodata_slices:
        idx = 32
        n = len(rd)
        while idx < n - 16:
            pos = rd.find(b"\x00" * 12, idx)
            if pos == -1:
                break
            for off in (pos - 32, pos - 36, pos - 40):
                if off >= 0:
                    raw_k = rd[off:off + 32]
                    if raw_k.count(0) <= 4:
                        for m in (0x5A, 0x00):
                            key32 = bytes(b ^ m for b in raw_k) if m else raw_k
                            pt = _xor_decrypt_32(ct_bytes, key32)
                            if pt:
                                kv = parse_kv_config_text(pt)
                                if kv:
                                    return kv, pt, f"tier4_zpad_rodata_mask_0x{m:02x}"
            idx = pos + 12

    return None


def _is_hex_config_bytes(raw: bytes) -> bytes | None:
    s = raw.strip()
    if len(s) < 40 or len(s) > 16384:
        return None
    compact = re.sub(rb"\s+", b"", s)
    if len(compact) < 40 or (len(compact) % 2) != 0:
        return None
    if not re.fullmatch(rb"[0-9a-fA-F]+", compact):
        return None
    try:
        return bytes.fromhex(compact.decode("ascii"))
    except ValueError:
        return None


def run_breakthrough_a_native_xor(
    directory: Path,
    ep_bucket: dict,
    so_paths: list[Path],
    native_dec_notes: list[str],
    empty_config_stubs: list[str],
) -> bool:
    recovered_any = False

    # 1. Gather candidate config files (including 0-byte / 2-byte empty config stubs!)
    cand_files: list[tuple[str, Path, bytes]] = []
    for sub in ("resources/res/raw", "res/raw", "resources/assets", "assets"):
        p_dir = directory / sub
        if not p_dir.is_dir():
            continue
        for fp in sorted(p_dir.iterdir()):
            if not fp.is_file() or fp.is_symlink():
                continue
            nl = fp.name.lower()
            if fp.suffix.lower() in MEDIA_ASSET_SKIP_EXTS:
                continue
            rel = fp.relative_to(directory).as_posix()
            try:
                fsize = fp.stat().st_size
            except OSError:
                continue
            # Explicitly capture 0-byte or truncated <=4-byte `____` stubs for ground-truth accounting!
            if nl in ("____", "___", "__", "_") and fsize <= 4:
                empty_config_stubs.append(f"{rel}({fsize}B)")
                continue
            raw = read_bytes_safely(fp, 32 * 1024)
            if not raw:
                continue
            if b"host:=" in raw or b"port:=" in raw:
                txt = decode_text_file(raw)
                kv = parse_kv_config_text(txt)
                if kv:
                    host = kv.get("host") or kv.get("HOST") or kv.get("server") or ""
                    port = kv.get("port") or kv.get("PORT") or ""
                    if host:
                        record_endpoint(
                            ep_bucket, host, "L3_assets_plaintext_kv", "plaintext_kv_config",
                            rel, txt, port=port, from_url=True, high_trust_channel=True, decrypted_meta=kv
                        )
                        native_dec_notes.append(f"plaintext_kv:{rel}:mode={kv.get('mode','')}:tls={kv.get('tls','')}")
                        recovered_any = True
                continue
            ct = _is_hex_config_bytes(raw)
            if ct is not None:
                cand_files.append((rel, fp, ct))
            elif nl in ("____", "___", "__", "_", "nconfig") and len(raw) >= 16:
                # Try Base64-decoded or raw binary ciphertext as fallback
                b64_try = try_b64_decode(raw.decode("ascii", errors="ignore"))
                if b64_try and ("host:=" in b64_try or "port:=" in b64_try):
                    kv = parse_kv_config_text(b64_try)
                    if kv and kv.get("host"):
                        record_endpoint(
                            ep_bucket, kv["host"], "L4_native_xor_decrypt", "b64_kv_config",
                            rel, b64_try, port=kv.get("port", ""), from_url=True, high_trust_channel=True, decrypted_meta=kv
                        )
                        native_dec_notes.append(f"b64_kv:{rel}")
                        recovered_any = True
                        continue
                cand_files.append((rel, fp, raw))

    if not cand_files:
        return recovered_any

    # 2. Gather candidate .so files
    def _so_priority(p: Path) -> tuple[int, int, str]:
        s = p.as_posix().lower()
        name = p.name.lower()
        is_app = 0 if name == "libapp.so" else (1 if "nfc" in name else 2)
        arch = 0 if "x86_64" in s else (1 if "arm64-v8a" in s else (2 if "armeabi" in s else 3))
        return (is_app, arch, s)

    ordered_sos = sorted(
        [p for p in so_paths if p.name.lower() == "libapp.so" or not any(p.name.lower().startswith(pr) for pr in STOCK_SKIP_SO_PREFIXES)],
        key=_so_priority,
    )[:6]

    rodata_slices: list[bytes] = []
    so_rel_used = ""
    for sp in ordered_sos:
        raw_so = read_bytes_safely(sp, 35 * 1024 * 1024)
        if not raw_so:
            continue
        if b"decryptXorHexKey" in raw_so or b"loadNConfig" in raw_so or b"decrypt_sha" in raw_so or sp.name.lower() == "libapp.so":
            rodata_slices.extend(parse_elf_rodata_slices(raw_so))
            if not so_rel_used:
                so_rel_used = sp.relative_to(directory).as_posix()
            if b"decryptXorHexKey" in raw_so or b"loadNConfig" in raw_so:
                break

    cert_blobs: list[bytes] = []
    for cpath in (directory / "resources/assets/myapi.der", directory / "assets/myapi.der"):
        if cpath.is_file():
            cb = read_bytes_safely(cpath, 65536)
            if cb:
                cert_blobs.append(cb)
    for meta_sub in ("resources/META-INF", "META-INF", "original/META-INF"):
        mp = directory / meta_sub
        if mp.is_dir():
            for mf in mp.iterdir():
                if mf.is_file() and mf.suffix.upper() in (".RSA", ".DSA", ".EC", ".DER", ".CER"):
                    cb = read_bytes_safely(mf, 256 * 1024)
                    if cb:
                        cert_blobs.append(cb)

    # 3. Decrypt each candidate config
    for rel, _fp, ct in cand_files:
        res = decrypt_native_xor_config(ct, rodata_slices, cert_blobs)
        if res is None:
            native_dec_notes.append(f"xor_decrypt_failed:{rel}:len={len(ct)}")
            continue
        kv, pt, method = res
        host = kv.get("host") or kv.get("HOST") or kv.get("server") or ""
        port = kv.get("port") or kv.get("PORT") or ""
        if host:
            um = URL_RE.search(host)
            if um:
                host_clean = um.group(2)
                port = port or (um.group(3) or "")
            else:
                host_clean = host.split(":", 1)[0] if (":" in host and host.split(":", 1)[1].isdigit()) else host
                if ":" in host and not port and host.split(":", 1)[1].isdigit():
                    port = host.split(":", 1)[1]
            record_endpoint(
                ep_bucket,
                host_clean,
                "L4_native_xor_decrypt",
                f"native_libapp_xor_{method}",
                f"{rel} + {so_rel_used}" if so_rel_used else rel,
                pt,
                port=port,
                from_url=True,
                high_trust_channel=True,
                decrypted_meta=kv,
            )
            native_dec_notes.append(
                f"decrypted:{rel}:{method}:mode={kv.get('mode','')}:tls={kv.get('tls','')}:port={port}"
            )
            recovered_any = True

    return recovered_any


# ----------------------- BREAKTHROUGH B: Pure-Python Static JS Unpackers -----------------------

def _read_js_string(src: str, start: int) -> tuple[str, int] | None:
    n = len(src)
    if start >= n or src[start] not in ("'", '"'):
        return None
    quote = src[start]
    i = start + 1
    out: list[str] = []
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 1
            if i >= n:
                break
            esc = src[i]
            if esc == "n":
                out.append("\n")
            elif esc == "r":
                out.append("\r")
            elif esc == "t":
                out.append("\t")
            elif esc == "x" and i + 2 < n:
                hx = src[i + 1:i + 3]
                if re.fullmatch(r"[0-9a-fA-F]{2}", hx):
                    out.append(chr(int(hx, 16)))
                    i += 3
                    continue
                out.append("x")
            elif esc == "u" and i + 4 < n:
                hx = src[i + 1:i + 5]
                if re.fullmatch(r"[0-9a-fA-F]{4}", hx):
                    out.append(chr(int(hx, 16)))
                    i += 5
                    continue
                out.append("u")
            else:
                out.append(esc)
            i += 1
        elif ch == quote:
            return "".join(out), i + 1
        else:
            out.append(ch)
            i += 1
    return None


def _skip_ws(src: str, pos: int) -> int:
    n = len(src)
    while pos < n and src[pos] in " \t\r\n":
        pos += 1
    return pos


def _dean_edwards_encode(c: int, a: int) -> str:
    prefix = "" if c < a else _dean_edwards_encode(c // a, a)
    rem = c % a
    return prefix + (chr(rem + 29) if rem > 35 else "0123456789abcdefghijklmnopqrstuvwxyz"[rem])


DEAN_EDWARDS_HEAD_RE = re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[a-zA-Z_$]\w*\s*\)")


def unpack_dean_edwards(js_text: str, max_depth: int = 2) -> list[str]:
    unpacked_blocks: list[str] = []
    if "eval(function(p,a,c,k,e," not in js_text and not DEAN_EDWARDS_HEAD_RE.search(js_text):
        return unpacked_blocks

    pos = 0
    while True:
        m = DEAN_EDWARDS_HEAD_RE.search(js_text, pos)
        if not m:
            break
        arg_open = js_text.find("}(", m.end())
        if arg_open == -1 or arg_open - m.end() > 1500:
            pos = m.end()
            continue
        cur = _skip_ws(js_text, arg_open + 2)
        p_res = _read_js_string(js_text, cur)
        if not p_res:
            pos = m.end()
            continue
        p_str, cur = p_res
        cur = _skip_ws(js_text, cur)
        if cur >= len(js_text) or js_text[cur] != ",":
            pos = m.end()
            continue
        cur = _skip_ws(js_text, cur + 1)
        m_a = re.match(r"(\d+)\s*,\s*(\d+)\s*,", js_text[cur:cur + 40])
        if not m_a:
            pos = m.end()
            continue
        a_val, c_val = int(m_a.group(1)), int(m_a.group(2))
        cur = _skip_ws(js_text, cur + m_a.end())
        k_res = _read_js_string(js_text, cur)
        if not k_res:
            pos = m.end()
            continue
        k_str, cur = k_res
        delim = "|"
        m_sp = re.match(r"\s*\.split\s*\(\s*(['\"])(.*?)\1\s*\)", js_text[cur:cur + 40])
        if m_sp:
            delim = m_sp.group(2)
            cur += m_sp.end()
        sym_list = k_str.split(delim) if delim else list(k_str)
        if a_val < 2 or a_val > 95 or c_val <= 0 or c_val > 500000:
            pos = cur
            continue

        lookup: dict[str, str] = {}
        for idx in range(min(c_val, len(sym_list))):
            tok = sym_list[idx]
            if tok:
                lookup[_dean_edwards_encode(idx, a_val)] = tok
        decoded = re.sub(r"\b\w+\b", lambda mm: lookup.get(mm.group(0), mm.group(0)), p_str)
        unpacked_blocks.append(decoded)
        if max_depth > 1 and DEAN_EDWARDS_HEAD_RE.search(decoded):
            unpacked_blocks.extend(unpack_dean_edwards(decoded, max_depth=max_depth - 1))
        pos = max(cur, m.end())

    return unpacked_blocks


SOJSON_ARR_RE = re.compile(r"\b(_0x[0-9a-fA-F]{3,8})\s*=\s*\[")
# Matches BOTH quoted hex ('\u202a103a', 'key') and unquoted hex (0x1a3, 'key') used in jsjiami.com.v7!
SOJSON_CALL_2ARG_RE = re.compile(
    r"\b(_0x[0-9a-fA-F]{3,8})\s*\(\s*(?:(['\"])([^'\"\n]{1,20})\2|(0[xX][0-9a-fA-F]{1,6}|\d{1,6}))\s*,\s*(['\"])([^'\"\n]{1,16})\5\s*\)"
)
SOJSON_CALL_1ARG_RE = re.compile(
    r"\b(_0x[0-9a-fA-F]{3,8})\s*\(\s*(?:(['\"])([^'\"\n]{1,20})\2|(0[xX][0-9a-fA-F]{1,6}|\d{1,6}))\s*\)"
)
JS_ALIAS_RE = re.compile(r"\b(?:var|let|const)?\s*(_0x[0-9a-fA-F]{3,8})\s*=\s*(_0x[0-9a-fA-F]{3,8})\b")
SOJSON_SWAPPED_TRANS = str.maketrans(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
)


def _rc4_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _b64_decode_mode(s: str, mode: str) -> bytes | None:
    """
    Decode JS obfuscator base64 entry under 3 known encodings:
      - 'std_utf8_l1' : standard Base64 -> UTF-8 string -> Latin1 raw bytes (sojson.v6)
      - 'swp_raw'     : swapped-case Base64 -> raw bytes directly (jsjiami.v7 / obfuscator.io RC4)
      - 'std_raw'     : standard Base64 -> raw bytes directly
    """
    if not s:
        return b""
    t = s.translate(SOJSON_SWAPPED_TRANS) if mode.startswith("swp") else s
    pad = (-len(t)) % 4
    if pad:
        t += "=" * pad
    try:
        raw = base64.b64decode(t, validate=False)
        if mode.endswith("utf8_l1"):
            return raw.decode("utf-8").encode("latin1")
        return raw
    except Exception:
        return None


def _decode_obf_utf8(raw: bytes) -> str | None:
    """Decode RC4/Base64 output, supporting both direct UTF-8 and JS escape/URI percent-encoded UTF-8."""
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            # Handle obfuscator.io style where RC4 produces UTF-8 bytes after Latin1 percent-encoding
            s = unquote_to_bytes("".join(f"%{b:02x}" for b in raw)).decode("utf-8")
        except Exception:
            return None
    return s


def _is_clean_js_string(b: bytes) -> bool:
    if not b:
        return True
    s = _decode_obf_utf8(b)
    if s is None:
        return False
    bad = 0
    for ch in s:
        o = ord(ch)
        if o < 32 and ch not in ("\t", "\n", "\r"):
            return False
        if o == 0x7F or 0x80 <= o <= 0x9F or o == 0xFFFD:
            return False
        if o > 0x9FFF and not (0xFF00 <= o <= 0xFFEF or 0x3000 <= o <= 0x303F):
            bad += 1
    return (bad / max(1, len(s))) <= 0.15


def _parse_js_string_array(js_text: str, bracket_pos: int) -> list[str] | None:
    n = len(js_text)
    if bracket_pos >= n or js_text[bracket_pos] != "[":
        return None
    cur = bracket_pos + 1
    items: list[str] = []
    while cur < n:
        cur = _skip_ws(js_text, cur)
        if cur >= n:
            return None
        ch = js_text[cur]
        if ch == "]":
            return items
        if ch in ("'", '"'):
            res = _read_js_string(js_text, cur)
            if not res:
                return None
            val, cur = res
            items.append(val)
        else:
            m_id = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", js_text[cur:cur + 64])
            if not m_id:
                return None
            items.append(m_id.group(0))
            cur += m_id.end()
        cur = _skip_ws(js_text, cur)
        if cur < n and js_text[cur] == ",":
            cur += 1
        elif cur < n and js_text[cur] == "]":
            return items
        else:
            return None
    return None


def _parse_js_int_index(raw_quoted: str | None, raw_num: str | None) -> int | None:
    if raw_quoted is not None:
        s = BIDI_CTRL_RE.sub("", raw_quoted).strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        if s and re.fullmatch(r"[0-9a-fA-F]{1,6}", s):
            return int(s, 16)
        return None
    if raw_num is not None:
        try:
            return int(raw_num, 16) if raw_num.startswith(("0x", "0X")) else int(raw_num, 10)
        except ValueError:
            return None
    return None


def unpack_sojson_or_jsjiami(js_text: str) -> tuple[str, list[str], dict] | None:
    """
    Unified pure-Python static unpacker for BOTH `sojson.v6` AND `jsjiami.com.v7` (0 JS execution).
    Searches the ENTIRE file (including bottom-placed string array functions in 3MB+ bundles), resolves
    decoder alias chains (`var _0x50de18 = _0x5ec5;`), supports both quoted and unquoted hex indices,
    and automatically discovers Base64 variant + RC4/non-RC4 + circular array shift S.
    """
    if "_0x" not in js_text:
        return None

    # 1. Locate the largest `_0xXXXX = [...]` string array anywhere in the file
    best_arr: list[str] | None = None
    for m in SOJSON_ARR_RE.finditer(js_text):
        # Quick pre-check: must start with quote or _0x identifier
        nxt = _skip_ws(js_text, m.end())
        if nxt >= len(js_text) or js_text[nxt] not in ("'", '"', "_"):
            continue
        arr = _parse_js_string_array(js_text, m.end() - 1)
        if arr and len(arr) >= 20:
            if best_arr is None or len(arr) > len(best_arr):
                best_arr = arr
    if not best_arr:
        return None
    arr_len = len(best_arr)

    # 2. Build alias equivalence groups (`var _0xA = _0xB;`) so aliased decoder calls merge together
    parent_map: dict[str, str] = {}
    for am in JS_ALIAS_RE.finditer(js_text):
        lhs, rhs = am.group(1), am.group(2)
        if lhs != rhs:
            parent_map[lhs] = rhs

    def _root_fn(fn: str) -> str:
        seen = set()
        cur = fn
        while cur in parent_map and cur not in seen:
            seen.add(cur)
            cur = parent_map[cur]
        return cur

    # 3. Collect 2-arg RC4 calls (grouped by canonical root function)
    calls2_by_root: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for m in SOJSON_CALL_2ARG_RE.finditer(js_text):
        idx_i = _parse_js_int_index(m.group(3), m.group(4))
        if idx_i is None:
            continue
        calls2_by_root[_root_fn(m.group(1))].append((idx_i, m.group(6)))

    use_rc4 = False
    target_root = ""
    probe_pairs: list[tuple[int, bytes]] = []

    if calls2_by_root:
        target_root, c2_list = max(calls2_by_root.items(), key=lambda kv: len(kv[1]))
        if len(c2_list) >= 5:
            use_rc4 = True
            seen_p = set()
            for idx_i, ks in c2_list:
                p = (idx_i, ks)
                if p not in seen_p:
                    seen_p.add(p)
                    probe_pairs.append((idx_i, ks.encode("latin1", errors="ignore")))
                if len(probe_pairs) >= 24:
                    break

    # Fallback: 1-arg Base64-only calls (some jsjiami.com.v7 configs disable RC4)
    if not use_rc4:
        calls1_by_root: dict[str, list[int]] = defaultdict(list)
        for m in SOJSON_CALL_1ARG_RE.finditer(js_text):
            idx_i = _parse_js_int_index(m.group(3), m.group(4))
            if idx_i is not None:
                calls1_by_root[_root_fn(m.group(1))].append(idx_i)
        if not calls1_by_root:
            return None
        target_root, c1_list = max(calls1_by_root.items(), key=lambda kv: len(kv[1]))
        if len(c1_list) < 5:
            return None
        seen_i = set()
        for idx_i in c1_list:
            if idx_i not in seen_i:
                seen_i.add(idx_i)
                probe_pairs.append((idx_i, b""))
            if len(probe_pairs) >= 24:
                break

    # 4. Try decoding modes in priority order: std_utf8_l1 (sojson.v6) -> swp_raw (jsjiami.v7) -> std_raw
    sample_entries = [x for x in best_arr[1:50] if len(x) >= 4]
    candidate_modes = []
    for mode in ("std_utf8_l1", "swp_raw", "std_raw"):
        ok_cnt = sum(1 for x in sample_entries if _b64_decode_mode(x, mode) is not None)
        if ok_cnt >= max(3, int(len(sample_entries) * 0.45)):
            candidate_modes.append(mode)
    if not candidate_modes:
        return None

    best_mode = ""
    best_shift = -1
    best_score = 0
    best_pre: list[bytes | None] = []
    min_needed = max(4, int(len(probe_pairs) * 0.78))

    for mode in candidate_modes:
        pre_bytes = [_b64_decode_mode(x, mode) for x in best_arr]
        for shift in range(arr_len):
            ok = 0
            failed = 0
            max_fail = len(probe_pairs) - min_needed
            for idx_i, kb in probe_pairs:
                ct = pre_bytes[(idx_i + shift) % arr_len]
                if ct is None:
                    failed += 1
                    if failed > max_fail:
                        break
                    continue
                pt = _rc4_bytes(ct, kb) if use_rc4 else ct
                if _is_clean_js_string(pt):
                    ok += 1
                else:
                    failed += 1
                    if failed > max_fail:
                        break
            if ok >= min_needed and ok > best_score:
                best_score = ok
                best_shift = shift
                best_mode = mode
                best_pre = pre_bytes
                if ok == len(probe_pairs):
                    break
        if best_score == len(probe_pairs):
            break

    if best_shift == -1:
        return None

    # 5. Decode all matching calls (including all aliases of target_root!)
    decoded_cache: dict[tuple[int, str], str] = {}
    decoded_strings: list[str] = []

    def _dec_one(idx_i: int, key_s: str) -> str | None:
        ck = (idx_i, key_s)
        if ck in decoded_cache:
            return decoded_cache[ck]
        ct = best_pre[(idx_i + best_shift) % arr_len]
        if ct is None:
            return None
        pt_b = _rc4_bytes(ct, key_s.encode("latin1", errors="ignore")) if use_rc4 else ct
        s = _decode_obf_utf8(pt_b)
        if s is None:
            return None
        decoded_cache[ck] = s
        decoded_strings.append(s)
        return s

    if use_rc4:
        def _repl2(m: re.Match) -> str:
            if _root_fn(m.group(1)) != target_root:
                return m.group(0)
            idx_i = _parse_js_int_index(m.group(3), m.group(4))
            if idx_i is None:
                return m.group(0)
            val = _dec_one(idx_i, m.group(6))
            return json.dumps(val, ensure_ascii=False) if val is not None else m.group(0)
        reconstructed = SOJSON_CALL_2ARG_RE.sub(_repl2, js_text)
    else:
        def _repl1(m: re.Match) -> str:
            if _root_fn(m.group(1)) != target_root:
                return m.group(0)
            idx_i = _parse_js_int_index(m.group(3), m.group(4))
            if idx_i is None:
                return m.group(0)
            val = _dec_one(idx_i, "")
            return json.dumps(val, ensure_ascii=False) if val is not None else m.group(0)
        reconstructed = SOJSON_CALL_1ARG_RE.sub(_repl1, js_text)

    flavor = "jsjiami_v7" if "jsjiami" in js_text[:200] else "sojson_v6"
    meta = {
        "flavor": flavor,
        "decoder_fn": target_root,
        "array_len": arr_len,
        "shift": best_shift,
        "mode": best_mode,
        "rc4": use_rc4,
        "probe_score": f"{best_score}/{len(probe_pairs)}",
        "decoded_unique": len(decoded_cache),
    }
    return reconstructed, decoded_strings, meta


JS_CONCAT_PAIR_RE = re.compile(r'(["\'])([^"\'\n\\]{1,120})\1\s*\+\s*(["\'])([^"\'\n\\]{1,120})\3')


def fold_js_string_concats(text: str, passes: int = 4) -> str:
    cur = text
    for _ in range(passes):
        nxt = JS_CONCAT_PAIR_RE.sub(lambda m: '"' + m.group(2) + m.group(4) + '"', cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


# ----------------------- Text & Binary Scanners -----------------------

def try_b64_decode(s: str) -> str | None:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    try:
        b = base64.b64decode(s, validate=False)
        if not b or len(b) > 1024:
            return None
        txt = b.decode("utf-8", errors="ignore")
        if sum(32 <= ord(c) < 127 for c in txt) < len(txt) * 0.8:
            return None
        return txt
    except Exception:
        return None


def decode_npstringfog_hex(hex_str: str, key: str) -> str | None:
    if not key or len(hex_str) < 8 or len(hex_str) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError:
        return None
    kb = key.encode("utf-8", errors="ignore")
    if not kb:
        return None
    out = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw))
    try:
        txt = out.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not txt or sum(32 <= ord(c) < 127 for c in txt) < len(txt) * 0.85:
        return None
    return txt


def extract_from_decoded_str(
    decoded: str, layer: str, rule: str, rel: str, ep_bucket: dict, raw_ctx: str, high_trust: bool = True
) -> bool:
    hit = False
    for m in URL_RE.finditer(decoded):
        record_endpoint(ep_bucket, m.group(2), layer, rule, rel, f"{decoded} <- {raw_ctx}", port=m.group(3) or "", from_url=True, high_trust_channel=high_trust)
        hit = True
    for m in IPV4_PORT_RE.finditer(decoded):
        record_endpoint(ep_bucket, m.group(1), layer, rule, rel, f"{decoded} <- {raw_ctx}", port=m.group(2), from_url=True, high_trust_channel=high_trust)
        hit = True
    if not hit:
        s = decoded.strip()
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s) and is_valid_public_ipv4(s):
            record_endpoint(ep_bucket, s, layer, rule, rel, f"{decoded} <- {raw_ctx}", from_url=True, high_trust_channel=high_trust)
            hit = True
        # CRITICAL FIX: bare decoded strings without scheme:// use from_url=False (blocks java.vm.name, org.jitsi.meet!)
        elif re.fullmatch(r"[a-zA-Z0-9.-]{4,100}", s) and classify_domain(s, from_url=False):
            record_endpoint(ep_bucket, s, layer, rule, rel, f"{decoded} <- {raw_ctx}", from_url=False, high_trust_channel=high_trust)
            hit = True
    return hit


def scan_text_layer(
    text: str,
    rel: str,
    layer: str,
    ep_bucket: dict,
    np_keys: list[str],
    crypto_hits: list[str],
    manual_ui_hits: list[str],
    empty_pref_hosts: list[str],
    high_trust: bool = False,
) -> None:
    if not text:
        return

    for m in URL_RE.finditer(text):
        host = m.group(2)
        port = m.group(3) or ""
        s = max(0, m.start() - 40)
        e = min(len(text), m.end() + 60)
        record_endpoint(ep_bucket, host, layer, "url_scheme", rel, text[s:e], port=port, from_url=True, high_trust_channel=high_trust)

    for m in IPV4_PORT_RE.finditer(text):
        s = max(0, m.start() - 40)
        e = min(len(text), m.end() + 40)
        if not VERSION_NOISE_CTX_RE.search(text[s:e]):
            record_endpoint(ep_bucket, m.group(1), layer, "ipv4_port", rel, text[s:e], port=m.group(2), from_url=True, high_trust_channel=high_trust)

    for m in re.finditer(r'["\']((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})["\']', text):
        ip = m.group(1)
        if is_valid_public_ipv4(ip):
            s = max(0, m.start() - 60)
            e = min(len(text), m.end() + 60)
            if not VERSION_NOISE_CTX_RE.search(text[s:e]):
                record_endpoint(ep_bucket, ip, layer, "quoted_ipv4", rel, text[s:e], from_url=True, high_trust_channel=high_trust)

    for m in SOCKET_HOST_CALL_RE.finditer(text):
        record_endpoint(ep_bucket, m.group(1), layer, "socket_host_call", rel, m.group(0), port=m.group(2), from_url=False, high_trust_channel=True)

    for m in PREF_HOST_DEFAULT_RE.finditer(text):
        val = m.group(1).strip()
        if not val:
            if len(empty_pref_hosts) < 8:
                empty_pref_hosts.append(f"{rel}: {sanitize_snippet(m.group(0), 100)}")
        else:
            um = URL_RE.search(val)
            if um:
                record_endpoint(ep_bucket, um.group(2), layer, "pref_host_default", rel, m.group(0), port=um.group(3) or "", from_url=True, high_trust_channel=True)
            else:
                record_endpoint(ep_bucket, val.split(":")[0], layer, "pref_host_default", rel, m.group(0), from_url=False, high_trust_channel=True)

    for m in HOST_FIELD_ASSIGN_RE.finditer(text):
        val = m.group(1).strip()
        um = URL_RE.search(val)
        if um:
            record_endpoint(ep_bucket, um.group(2), layer, "host_field_assign", rel, m.group(0), port=um.group(3) or "", from_url=True, high_trust_channel=True)
        else:
            host_only = val.split("/")[0].split(":")[0]
            port_only = val.split("/")[0].split(":")[1] if ":" in val.split("/")[0] else ""
            if is_valid_public_ipv4(host_only) or classify_domain(host_only, from_url=False):
                record_endpoint(ep_bucket, host_only, layer, "host_field_assign", rel, m.group(0), port=port_only, from_url=False, high_trust_channel=True)

    for m in DOMAIN_PORT_RE.finditer(text):
        p = int(m.group(2))
        if 80 <= p <= 65535:
            s = max(0, m.start() - 30)
            e = min(len(text), m.end() + 30)
            record_endpoint(ep_bucket, m.group(1), layer, "domain_port", rel, text[s:e], port=m.group(2), from_url=False, high_trust_channel=high_trust)

    for m in B64_SCHEME_RE.finditer(text):
        dec = try_b64_decode(m.group(1))
        if dec:
            extract_from_decoded_str(dec, "L5_obfuscated_static_decode", "b64_url_prefix", rel, ep_bucket, m.group(1)[:48])
    for m in B64_REV_SCHEME_RE.finditer(text):
        dec = try_b64_decode(m.group(1)[::-1])
        if dec:
            extract_from_decoded_str(dec, "L5_obfuscated_static_decode", "b64_reversed_url", rel, ep_bucket, m.group(1)[:48])
    for m in B64_CALL_RE.finditer(text):
        dec = try_b64_decode(m.group(1))
        if dec:
            extract_from_decoded_str(dec, "L5_obfuscated_static_decode", "b64_decode_call", rel, ep_bucket, m.group(0)[:60])
    for m in HEX_URL_RE.finditer(text):
        try:
            dec = bytes.fromhex(m.group(1)).decode("utf-8", errors="ignore")
            extract_from_decoded_str(dec, "L5_obfuscated_static_decode", "hex_ascii_url", rel, ep_bucket, m.group(1)[:48])
        except ValueError:
            pass
    for m in REV_URL_RE.finditer(text):
        extract_from_decoded_str(m.group(1)[::-1], "L5_obfuscated_static_decode", "reversed_url", rel, ep_bucket, m.group(1)[:48])
    for m in STR_CONCAT_URL_RE.finditer(text):
        extract_from_decoded_str(m.group(1) + m.group(2), "L5_obfuscated_static_decode", "str_concat_url", rel, ep_bucket, m.group(0)[:60])
    if np_keys and "NPStringFog.decode" in text:
        for m in NPSTRINGFOG_CALL_RE.finditer(text):
            hx = m.group(1)
            for k in np_keys:
                dec = decode_npstringfog_hex(hx, k)
                if dec:
                    extract_from_decoded_str(dec, "L5_obfuscated_static_decode", "npstringfog_xor_decode", rel, ep_bucket, m.group(0)[:60])
                    break

    if len(crypto_hits) < 8:
        cm = STRONG_CRYPTO_RE.search(text)
        if cm:
            crypto_hits.append(f"{rel}:{sanitize_snippet(cm.group(0), 70)}")
    if len(manual_ui_hits) < 8:
        mm = MANUAL_UI_INPUT_RE.search(text)
        if mm:
            manual_ui_hits.append(f"{rel}:{sanitize_snippet(mm.group(0), 70)}")


def scan_binary_blob(
    raw: bytes,
    rel: str,
    layer: str,
    so_tag: str,
    ep_bucket: dict,
    tg_signal_hits: list[str],
) -> None:
    if not raw:
        return
    if b"api.telegram.org" in raw:
        tg_signal_hits.append(f"{rel}:api.telegram.org")
        record_endpoint(ep_bucket, "api.telegram.org", layer, f"{so_tag}_tg_bot_api", rel, "api.telegram.org (native binary)", from_url=True)
    if b"decrypt_vec_or_original" in raw and len(tg_signal_hits) < 8:
        tg_signal_hits.append(f"{rel}:decrypt_vec_or_original")

    for m in re.finditer(rb"(?:https?|wss?|tcp|ssl|rtmps?)://[A-Za-z0-9._-]{3,110}(?::\d{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,120})?", raw):
        s_txt = m.group(0).decode("ascii", errors="ignore")
        um = URL_RE.match(s_txt)
        if um:
            ctx = raw[max(0, m.start() - 32):min(len(raw), m.end() + 48)].decode("ascii", errors="ignore")
            record_endpoint(ep_bucket, um.group(2), layer, f"{so_tag}_bin_url", rel, ctx, port=um.group(3) or "", from_url=True)

    for m in re.finditer(rb"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}):(\d{2,5})(?![0-9])", raw):
        ip = m.group(1).decode("ascii")
        port = m.group(2).decode("ascii")
        if is_valid_public_ipv4(ip) and 1 <= int(port) <= 65535:
            ctx = raw[max(0, m.start() - 40):min(len(raw), m.end() + 40)].decode("ascii", errors="ignore")
            if not VERSION_NOISE_CTX_RE.search(ctx):
                record_endpoint(ep_bucket, ip, layer, f"{so_tag}_bin_ipv4_port", rel, ctx, port=port, from_url=True)

    if so_tag in ("rustdesk_so", "flutter_libapp", "libapp", "libnfcgate", "asset_blob"):
        for m in re.finditer(rb'"(?:host|relay|api|id_server|relay_server|custom-rendezvous-server)"\s*:\s*"([A-Za-z0-9.:/_-]{4,120})"', raw):
            val = m.group(1).decode("ascii", errors="ignore")
            host_only = val.split("://")[-1].split("/")[0].split(":")[0]
            record_endpoint(ep_bucket, host_only, layer, f"{so_tag}_json_host", rel, m.group(0).decode("ascii", errors="ignore"), from_url=True, high_trust_channel=True)

        for m in re.finditer(rb'[\x00"\':= ]((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})[\x00"\':/\r\n ]', raw):
            ip = m.group(1).decode("ascii")
            if not is_valid_public_ipv4(ip):
                continue
            win = raw[max(0, m.start() - 48):min(len(raw), m.end() + 48)]
            ctx = win.decode("ascii", errors="ignore")
            if VERSION_NOISE_CTX_RE.search(ctx):
                continue
            if layer == "L4_native_elf_binary":
                if not re.search(r"(?i)(?:http|ws|tcp|host|server|relay|port|socket|api|21116|21117|5566|7777|5653|rendezvous|nfc|ServerIP)", ctx):
                    continue
            record_endpoint(ep_bucket, ip, layer, f"{so_tag}_bin_bare_ipv4", rel, ctx, from_url=True)


# ----------------------- Per-APK Deep Analyzer -----------------------

def analyze_one_apk(task: tuple) -> dict:
    row, dir_str, max_sec = task
    t0 = time.time()
    audit = load_audit()
    sid = row["sample_id"]
    rec = {
        "sample_id": sid,
        "cohort": row["cohort"],
        "route": row["route"],
        "cluster": row["cluster"],
        "in_old_1328": int(row["in_old_1328"]),
        "old_status": row["old_status"],
        "code_carrier": row["code_carrier"],
        "prior_audit_bucket": row["audit_bucket"],
        "prior_cond_union": int(row["cond_union"]),
        "mount_status": "missing_dir",
        "package": "",
        "packers_detected": [],
        "cpaas_sdks_detected": [],
        "scanned_sos": [],
        "endpoints": [],
        "native_dec_notes": [],
        "empty_config_stubs": [],
        "js_unpack_notes": [],
        "tg_signal_hits": [],
        "crypto_signals": [],
        "manual_ui_signals": [],
        "empty_pref_hosts": [],
        "aosp_nfc_only": False,
        "non_aosp_java_count": 0,
        "aosp_nfc_java_count": 0,
        "final_status": "",
        "covered_e1": 0,
        "primary_hit_channel": "",
        "root_cause_evidence": "",
        "errors": [],
        "seconds": 0.0,
    }

    ep_bucket: dict = {}
    packers: set[str] = set()
    cpaas_sdks: set[str] = set()
    crypto_hits: list[str] = []
    manual_ui_hits: list[str] = []
    empty_pref_hosts: list[str] = []
    native_dec_notes: list[str] = []
    empty_config_stubs: list[str] = []
    js_unpack_notes: list[str] = []
    tg_signal_hits: list[str] = []
    np_keys: list[str] = []

    if dir_str and Path(dir_str).is_dir():
        directory = Path(dir_str)
        rec["mount_status"] = "mounted"

        # ---- Layer 1: Manifest & XML resources ----
        for mf in (directory / "resources/AndroidManifest.xml", directory / "AndroidManifest.xml"):
            raw_m = read_bytes_safely(mf, 4 * 1024 * 1024)
            if raw_m:
                txt_m = decode_text_file(raw_m)
                pm = MANIFEST_PKG_RE.search(txt_m)
                if pm:
                    rec["package"] = pm.group(1)
                for dm in MANIFEST_DATA_HOST_RE.finditer(txt_m):
                    record_endpoint(ep_bucket, dm.group(1), "L1_res_manifest_xml", "manifest_data_host", mf.relative_to(directory).as_posix(), dm.group(0), from_url=False)
                for mm in MANIFEST_META_RE.finditer(txt_m):
                    mname = mm.group(1) or mm.group(4) or ""
                    mval = mm.group(2) or mm.group(3) or ""
                    if any(k in mname.lower() for k in ("host", "server", "url", "api", "endpoint", "domain")):
                        um = URL_RE.search(mval)
                        if um:
                            record_endpoint(ep_bucket, um.group(2), "L1_res_manifest_xml", "manifest_meta_url", mf.relative_to(directory).as_posix(), f"{mname}={mval}", port=um.group(3) or "", from_url=True, high_trust_channel=True)
                for pkw, pname in (
                    ("com.stub.StubApp", "360_Jiagu"),
                    ("com.secneo.apkwrapper", "Bangcle_SecNeo"),
                    ("com.tencent.StubShell", "Tencent_Legu"),
                    ("s.h.e.l.l.S", "iJiami"),
                    ("com.baidu.protect", "BaiduProtect"),
                ):
                    if pkw in txt_m:
                        packers.add(pname)
                break

        for res_base in (directory / "resources/res", directory / "res"):
            if not res_base.is_dir():
                continue
            for sp in res_base.glob("values*/strings.xml"):
                raw_s = read_bytes_safely(sp, 3 * 1024 * 1024)
                if not raw_s:
                    continue
                txt_s = decode_text_file(raw_s)
                rel_s = sp.relative_to(directory).as_posix()
                for sm in STRING_XML_RE.finditer(txt_s):
                    sname, sval = sm.group(1), sm.group(2).strip()
                    um = URL_RE.search(sval)
                    if um:
                        record_endpoint(ep_bucket, um.group(2), "L1_res_manifest_xml", "strings_xml_url", rel_s, f"{sname}={sval}", port=um.group(3) or "", from_url=True, high_trust_channel=True)
                    elif is_valid_public_ipv4(sval) and any(k in sname.lower() for k in ("host", "server", "ip", "url", "addr", "relay")):
                        record_endpoint(ep_bucket, sval, "L1_res_manifest_xml", "strings_xml_ip", rel_s, f"{sname}={sval}", from_url=True, high_trust_channel=True)
            xml_dir = res_base / "xml"
            if xml_dir.is_dir():
                for xp in xml_dir.glob("*.xml"):
                    raw_x = read_bytes_safely(xp, 512 * 1024)
                    if not raw_x:
                        continue
                    txt_x = decode_text_file(raw_x)
                    rel_x = xp.relative_to(directory).as_posix()
                    for nm in NSC_DOMAIN_RE.finditer(txt_x):
                        record_endpoint(ep_bucket, nm.group(1), "L1_res_manifest_xml", "network_security_config", rel_x, nm.group(0), from_url=False, high_trust_channel=False)
                    for pm in PREF_XML_TAG_RE.finditer(txt_x):
                        attrs = pm.group(1)
                        km = XML_ATTR_KEY_RE.search(attrs)
                        dm = XML_ATTR_DEF_RE.search(attrs)
                        if km and any(k in km.group(1).lower() for k in ("host", "server", "ip", "addr", "relay")):
                            if dm is None or not dm.group(1).strip():
                                if len(empty_pref_hosts) < 8:
                                    empty_pref_hosts.append(f"{rel_x}:key={km.group(1)}:default=''")
                            else:
                                val = dm.group(1).strip()
                                record_endpoint(ep_bucket, val.split(":")[0], "L1_res_manifest_xml", "pref_xml_default", rel_x, pm.group(0)[:120], from_url=False, high_trust_channel=True)
                        if "EditTextPreference" in pm.group(0) and len(manual_ui_hits) < 8:
                            manual_ui_hits.append(f"{rel_x}:EditTextPreference")
            lay_dir = res_base / "layout"
            if lay_dir.is_dir():
                for lp in list(lay_dir.glob("*.xml"))[:40]:
                    raw_l = read_bytes_safely(lp, 256 * 1024)
                    if not raw_l:
                        continue
                    txt_l = decode_text_file(raw_l)
                    mm = MANUAL_UI_INPUT_RE.search(txt_l)
                    if mm and len(manual_ui_hits) < 8:
                        manual_ui_hits.append(f"{lp.relative_to(directory).as_posix()}:{mm.group(0)}")

        # ---- Collect native .so libraries & detect packers / CPaaS SDKs ----
        so_paths: list[Path] = []
        has_flutter = False
        for lib_sub in ("resources/lib", "lib"):
            lb = directory / lib_sub
            if not lb.is_dir():
                continue
            for sp in lb.rglob("*.so"):
                if sp.is_symlink():
                    continue
                nl = sp.name.lower()
                if "flutter" in nl:
                    has_flutter = True
                for sig, pname in PACKER_SO_SIGNATURES:
                    if nl.startswith(sig):
                        packers.add(pname)
                for sig, cname in CPAAS_SO_SIGNATURES:
                    if nl.startswith(sig):
                        cpaas_sdks.add(cname)
                so_paths.append(sp)

        # ---- BREAKTHROUGH A: Native libapp.so XOR Config Decryptor + 0B Stub Accounting ----
        run_breakthrough_a_native_xor(directory, ep_bucket, so_paths, native_dec_notes, empty_config_stubs)

        # ---- Layer 4: Native ELF binary scan ----
        so_by_name: dict[str, Path] = {}
        for sp in sorted(so_paths, key=lambda p: (0 if "arm64-v8a" in p.as_posix() else (1 if "x86_64" in p.as_posix() else 2), p.as_posix())):
            so_by_name.setdefault(sp.name.lower(), sp)

        for nl, sp in so_by_name.items():
            if time.time() - t0 > max_sec * 0.45:
                rec["errors"].append(f"soft_timeout_so:{nl}")
                break
            if nl not in ("libapp.so", "librustdesk.so", "libso.so", "libnfcgate.so") and any(nl.startswith(pr) for pr in STOCK_SKIP_SO_PREFIXES):
                continue
            raw_so = read_bytes_safely(sp, 40 * 1024 * 1024)
            if not raw_so:
                continue
            rel_so = sp.relative_to(directory).as_posix()
            so_tag = "flutter_libapp" if (nl == "libapp.so" and has_flutter) else ("rustdesk_so" if nl == "librustdesk.so" else nl.replace(".so", ""))
            rec["scanned_sos"].append(nl)
            scan_binary_blob(raw_so, rel_so, "L4_native_elf_binary", so_tag, ep_bucket, tg_signal_hits)

        # ---- Walk sources/ and assets/ (com/android/nfc/ un-pruned!) ----
        own_pkg_prefix = ("sources/" + rec["package"].replace(".", "/") + "/") if rec["package"] else ""
        java_files: list[tuple[str, Path]] = []
        aosp_nfc_files: list[tuple[str, Path]] = []
        asset_text_files: list[tuple[str, Path]] = []
        asset_bin_files: list[tuple[str, Path]] = []

        for parent, dirs, names in os.walk(directory, followlinks=False):
            p_path = Path(parent)
            rel_dir = p_path.relative_to(directory).as_posix()
            if rel_dir != ".":
                rd_slash = rel_dir + "/"
                is_com_android_other = rd_slash.startswith("sources/com/android/") and not (
                    rd_slash.startswith("sources/com/android/nfc/") or rd_slash == "sources/com/android/"
                )
                if not (own_pkg_prefix and (rd_slash.startswith(own_pkg_prefix) or own_pkg_prefix.startswith(rd_slash))):
                    if is_com_android_other or rd_slash.startswith(PRUNE_JAVA_PREFIXES) or rd_slash.startswith(
                        ("resources/META-INF/", "META-INF/", "original/", "resources/lib/", "lib/", "resources/res/", "res/")
                    ):
                        dirs[:] = []
                        continue
            kept = []
            for d in dirs:
                if (p_path / d).is_symlink():
                    continue
                cand = (rel_dir + "/" if rel_dir != "." else "") + d + "/"
                is_com_android_other = cand.startswith("sources/com/android/") and not (
                    cand.startswith("sources/com/android/nfc/") or cand == "sources/com/android/"
                )
                if not (own_pkg_prefix and (cand.startswith(own_pkg_prefix) or own_pkg_prefix.startswith(cand))):
                    if is_com_android_other or cand.startswith(PRUNE_JAVA_PREFIXES) or cand.startswith(
                        ("resources/META-INF/", "META-INF/", "original/", "resources/lib/", "lib/", "resources/res/", "res/")
                    ):
                        continue
                kept.append(d)
            dirs[:] = kept

            for name in names:
                fp = p_path / name
                if fp.is_symlink():
                    continue
                suf = fp.suffix.lower()
                rel = fp.relative_to(directory).as_posix()
                nl = name.lower()
                is_asset = ("resources/assets/" in rel or rel.startswith("assets/"))
                if is_asset:
                    if nl == "39285efa.dex":
                        packers.add("DexShell_39285EFA")
                    if nl in ASSET_SKIP_EXACT or nl.startswith("__uniapp") or "flutter_assets/packages/" in rel:
                        continue
                    if suf in TEXT_ASSET_EXTS:
                        asset_text_files.append((rel, fp))
                    elif suf not in MEDIA_ASSET_SKIP_EXTS:
                        asset_bin_files.append((rel, fp))
                    continue
                if suf in (".java", ".kt", ".smali"):
                    if name in ("R.java", "R2.java", "BuildConfig.java"):
                        continue
                    if "stringfog" in nl:
                        raw_sf = read_bytes_safely(fp, 256 * 1024)
                        if raw_sf:
                            t_sf = decode_text_file(raw_sf)
                            for km in NPSTRINGFOG_KEY_RE.finditer(t_sf):
                                if km.group(1) not in np_keys:
                                    np_keys.append(km.group(1))
                    if rel.startswith("sources/com/android/nfc/"):
                        aosp_nfc_files.append((rel, fp))
                    else:
                        java_files.append((rel, fp))

        rec["non_aosp_java_count"] = len(java_files)
        rec["aosp_nfc_java_count"] = len(aosp_nfc_files)
        if len(java_files) == 0 and len(aosp_nfc_files) > 0:
            rec["aosp_nfc_only"] = True

        # ---- Layer 2: Java/Kotlin/Smali scan ----
        for rel, fp in java_files + aosp_nfc_files:
            if time.time() - t0 > max_sec * 0.70:
                rec["errors"].append("soft_timeout_java")
                break
            raw = read_bytes_safely(fp, 4 * 1024 * 1024)
            if not raw:
                continue
            txt = decode_text_file(raw)
            if not txt:
                continue
            for ksig, cname in (
                ("io.agora.rtc", "Agora"),
                ("com.tencent.trtc", "TRTC_TXLiteAV"),
                ("com.ss.bytertc", "BytePlus_VolcRTC"),
                ("com.netease.lava.nertc", "NetEase_NERtc"),
                ("com.netease.nrtc", "NetEase_NRTC"),
                ("im.zego.zegoexpress", "Zego"),
                ("com.cisco.webex", "Cisco_Webex"),
                ("io.livekit", "LiveKit"),
                ("video.pano", "Pano_RTC"),
            ):
                if ksig in txt:
                    cpaas_sdks.add(cname)
            scan_text_layer(txt, rel, "L2_java_smali", ep_bucket, np_keys, crypto_hits, manual_ui_hits, empty_pref_hosts)

        # ---- Layer 3 & BREAKTHROUGH B: Asset text files + Dean Edwards + sojson.v6 + jsjiami.com.v7 ----
        for rel, fp in asset_text_files:
            if time.time() - t0 > max_sec * 0.94:
                rec["errors"].append("soft_timeout_assets_txt")
                break
            raw = read_bytes_safely(fp, 15 * 1024 * 1024)
            if not raw:
                continue
            txt = decode_text_file(raw)
            if not txt:
                continue
            scan_text_layer(txt, rel, "L3_assets_js_config", ep_bucket, np_keys, crypto_hits, manual_ui_hits, empty_pref_hosts)

            if fp.suffix.lower() in (".js", ".mjs", ".html", ".htm"):
                # B1: Dean Edwards static unpacker
                de_blocks = unpack_dean_edwards(txt)
                if de_blocks:
                    js_unpack_notes.append(f"dean_edwards:{rel}:blocks={len(de_blocks)}")
                    for blk in de_blocks:
                        folded = fold_js_string_concats(blk)
                        scan_text_layer(folded, rel, "L5_js_static_unpack", ep_bucket, np_keys, crypto_hits, manual_ui_hits, empty_pref_hosts, high_trust=True)
                        sj_inner = unpack_sojson_or_jsjiami(blk)
                        if sj_inner:
                            recon_i, dec_strs_i, meta_i = sj_inner
                            js_unpack_notes.append(f"{meta_i['flavor']}_in_de:{rel}:shift={meta_i['shift']}:n={meta_i['decoded_unique']}")
                            scan_text_layer(fold_js_string_concats(recon_i), rel, "L5_js_static_unpack", ep_bucket, np_keys, crypto_hits, manual_ui_hits, empty_pref_hosts, high_trust=True)
                            for ds in dec_strs_i:
                                if "://" in ds or re.search(r"\d+\.\d+\.\d+\.\d+", ds):
                                    extract_from_decoded_str(ds, "L5_js_static_unpack", f"{meta_i['flavor']}_rc4_str", rel, ep_bucket, "js_inner")

                # B2: Direct sojson.v6 / jsjiami.com.v7 static unpacker (ke.js / yu.js / app-service.js)
                sj = unpack_sojson_or_jsjiami(txt)
                if sj:
                    recon, dec_strs, meta = sj
                    js_unpack_notes.append(
                        f"{meta['flavor']}:{rel}:fn={meta['decoder_fn']}:mode={meta['mode']}:shift={meta['shift']}:score={meta['probe_score']}:n={meta['decoded_unique']}"
                    )
                    folded_sj = fold_js_string_concats(recon)
                    scan_text_layer(folded_sj, rel, "L5_js_static_unpack", ep_bucket, np_keys, crypto_hits, manual_ui_hits, empty_pref_hosts, high_trust=True)
                    for ds in dec_strs:
                        if "://" in ds or re.search(r"\d+\.\d+\.\d+\.\d+", ds):
                            extract_from_decoded_str(ds, "L5_js_static_unpack", f"{meta['flavor']}_rc4_str", rel, ep_bucket, f"{meta['flavor']}:{meta['decoder_fn']}")

        # ---- Layer 3 Binary Assets ----
        for rel, fp in asset_bin_files[:25]:
            if time.time() - t0 > max_sec:
                rec["errors"].append("soft_timeout_assets_bin")
                break
            raw = read_bytes_safely(fp, 16 * 1024 * 1024)
            if not raw:
                continue
            scan_binary_blob(raw, rel, "L3_assets_binary_blob", "asset_blob", ep_bucket, tg_signal_hits)

    # ---- Merge verified prior C_CONFIG + prior audit baseline (with strict hygiene filter!) ----
    prior_verified_list = audit["prior_verified_apks"].get(sid, [])
    has_prior_verified = len(prior_verified_list) > 0
    existing_custom_hashes = {e["host_sha256"] for e in ep_bucket.values() if e["category"] == "C2_CUSTOM_HOST"}
    for item in prior_verified_list:
        hkind, dhost, hsha, s24, ly, rls, tfile, tag = item
        if hkind == "domain" and classify_domain(dhost, from_url=False) != "C2_CUSTOM_HOST":
            continue
        if hsha not in existing_custom_hashes:
            key = ("C2_CUSTOM_HOST", hkind, dhost if hkind == "domain" else f"__SHA__{hsha}")
            ep_bucket[key] = {
                "category": "C2_CUSTOM_HOST",
                "host_kind": hkind,
                "host_norm": dhost if hkind == "domain" else f"__SHA__{hsha}",
                "display_host": dhost,
                "host_sha256": hsha,
                "slash24": s24,
                "layers": [x for x in ly.split(";") if x] or ["L2_java_smali"],
                "rules": [x for x in rls.split(";") if x] or [f"prior_verified_{tag}"],
                "ports": [],
                "evidence": [{"layer": ly, "rule": f"prior_verified_{tag}", "file": tfile, "snippet": f"inherited_prior_verified:{dhost}"}],
                "high_trust": True,
                "decrypted_meta": {},
            }

    # ---- Finalize Mutually Exclusive Classification (2,122 Locked, ZERO U_REVIEW, Precision Priority) ----
    eps = sorted(
        ep_bucket.values(),
        key=lambda x: (
            0 if x["category"] == "C2_CUSTOM_HOST" else (1 if x["category"] == "ABUSED_PUBLIC_RELAY" else 2),
            x["host_kind"],
            x["display_host"],
        ),
    )
    rec["endpoints"] = eps
    rec["packers_detected"] = sorted(packers)
    rec["cpaas_sdks_detected"] = sorted(cpaas_sdks)
    rec["native_dec_notes"] = native_dec_notes[:8]
    rec["empty_config_stubs"] = empty_config_stubs[:4]
    rec["js_unpack_notes"] = js_unpack_notes[:8]
    rec["tg_signal_hits"] = tg_signal_hits[:6]
    rec["crypto_signals"] = crypto_hits[:6]
    rec["manual_ui_signals"] = manual_ui_hits[:6]
    rec["empty_pref_hosts"] = empty_pref_hosts[:6]

    custom_eps = [e for e in eps if e["category"] == "C2_CUSTOM_HOST"]
    abused_eps = [e for e in eps if e["category"] == "ABUSED_PUBLIC_RELAY"]
    oem_eps = [e for e in eps if e["category"] == "OEM_OVERLAP"]
    custom_layers = sorted({ly for e in custom_eps for ly in e["layers"]})

    is_packed = bool(packers) or row["code_carrier"] in ("packed_or_stub_code", "no_code_files")
    is_oem_client_pkg = any(rec["package"].startswith(pr) for pr in KNOWN_OEM_CLIENT_PACKAGE_PREFIXES)
    is_system_aosp_nfc = (rec["package"] == "com.android.nfc") or rec["aosp_nfc_only"]
    is_rtc_cpaas_cluster = any(
        k in row["cluster"]
        for k in ("Agora", "TRTC", "BytePlus", "NetEase", "Zego", "LiveKit", "Webex", "Pano", "NodeMedia", "Zoom", "WebRTC")
    )

    if rec["in_old_1328"] == 1:
        rec["covered_e1"] = 1
        rec["final_status"] = "E1_OLD_1328_BASELINE"
        rec["primary_hit_channel"] = "OLD_TABLE3_BASELINE"
        rec["root_cause_evidence"] = f"in_old_1328=1;clean_recovered_hosts={len(custom_eps)}"
    elif has_prior_verified:
        rec["covered_e1"] = 1
        rec["final_status"] = "E1_PRIOR_VERIFIED"
        rec["primary_hit_channel"] = "PRIOR_VERIFIED_PLUS_YUNHUIYI"
        rec["root_cause_evidence"] = f"prior_verified_hosts={len(prior_verified_list)};layers={';'.join(custom_layers)}"
    elif custom_eps:
        rec["covered_e1"] = 1
        if "L4_native_xor_decrypt" in custom_layers:
            rec["final_status"] = "E1_NEW_NATIVE_XOR_DECRYPT"
            rec["primary_hit_channel"] = "NATIVE_XOR_DECRYPT"
            rec["root_cause_evidence"] = "; ".join(native_dec_notes[:3])
        elif "L5_js_static_unpack" in custom_layers:
            rec["final_status"] = "E1_NEW_JS_STATIC_UNPACK"
            rec["primary_hit_channel"] = "JS_STATIC_UNPACK"
            rec["root_cause_evidence"] = "; ".join(js_unpack_notes[:3])
        else:
            rec["final_status"] = "E1_NEW_OTHER_DEEP_RECOVERY"
            rec["primary_hit_channel"] = "OTHER_DEEP_RECOVERY"
            ev0 = custom_eps[0]["evidence"][0] if custom_eps[0]["evidence"] else {}
            rec["root_cause_evidence"] = f"{ev0.get('layer','')}:{ev0.get('rule','')}:{ev0.get('file','')}"
    else:
        # Precision 6-way mutually exclusive attribution for non-E1 APKs
        rec["covered_e1"] = 0
        if is_system_aosp_nfc:
            rec["final_status"] = "M4_NO_HARDCODED_C2_LOCAL_OR_AOSP_STUB"
            rec["root_cause_evidence"] = f"system_aosp_or_oem_nfc_pkg:{rec['package']};aosp_nfc_files={rec['aosp_nfc_java_count']};no_custom_c2"
        elif is_oem_client_pkg or oem_eps:
            rec["final_status"] = "E3_OEM_OR_CPAAS_ONLY"
            ev_parts = ([f"pkg={rec['package']}"] if is_oem_client_pkg else []) + [e["display_host"] for e in oem_eps[:3]]
            rec["root_cause_evidence"] = "commercial_oem_client:" + ";".join(ev_parts)
        elif abused_eps or tg_signal_hits or row["cluster"] in (
            "Meeting|RustDesk-derived remote-control|4",
            "Meeting|RustDesk-derived remote-control|5",
        ):
            rec["final_status"] = "E2_ABUSED_PUBLIC_CHANNEL_ONLY"
            ev_parts = [e["display_host"] for e in abused_eps[:4]] + tg_signal_hits[:2]
            rec["root_cause_evidence"] = "public_channel:" + (";".join(ev_parts) or row["cluster"])
        elif is_packed:
            rec["final_status"] = "M3_PACKED_DEX_NO_UNENCRYPTED_ENDPOINT"
            rec["root_cause_evidence"] = f"packers={';'.join(sorted(packers)) or row['code_carrier']};scanned_sos={len(rec['scanned_sos'])}"
        elif empty_config_stubs:
            # Explicit ground truth for 0-byte / 2-byte `____` unconfigured templates!
            if empty_pref_hosts or manual_ui_hits:
                rec["final_status"] = "M1_RUNTIME_MANUAL_UI_OR_QR_INPUT"
                rec["root_cause_evidence"] = f"empty_native_config_stub:{';'.join(empty_config_stubs[:2])};manual_ui:{'; '.join((empty_pref_hosts+manual_ui_hits)[:2])}"
            else:
                rec["final_status"] = "M4_NO_HARDCODED_C2_LOCAL_OR_AOSP_STUB"
                rec["root_cause_evidence"] = f"empty_native_config_stub:{';'.join(empty_config_stubs[:2])};unconfigured_build_no_host"
        elif crypto_hits or js_unpack_notes or any("xor_decrypt_failed" in x for x in native_dec_notes):
            rec["final_status"] = "M2_STRONG_CRYPTO_OR_OBFUSCATION"
            ev_parts = [x for x in native_dec_notes if "failed" in x][:2] + js_unpack_notes[:2] + crypto_hits[:2]
            rec["root_cause_evidence"] = "crypto_or_obf:" + "; ".join(ev_parts)
        elif empty_pref_hosts or manual_ui_hits or (row["route"] == "NFCGate" and "NFCGate" in row["cluster"]):
            rec["final_status"] = "M1_RUNTIME_MANUAL_UI_OR_QR_INPUT"
            ev_parts = empty_pref_hosts[:2] + manual_ui_hits[:2]
            rec["root_cause_evidence"] = "manual_ui_or_empty_pref:" + ("; ".join(ev_parts) or f"cluster={row['cluster']};no_static_host")
        elif cpaas_sdks or (row["route"] == "RTC/conference" and is_rtc_cpaas_cluster) or row["cluster"].startswith("Meeting|NodeMedia"):
            rec["final_status"] = "E3_OEM_OR_CPAAS_ONLY"
            rec["root_cause_evidence"] = f"cpaas_sdk_only:{';'.join(sorted(cpaas_sdks)) or row['cluster']}"
        else:
            rec["final_status"] = "M4_NO_HARDCODED_C2_LOCAL_OR_AOSP_STUB"
            rec["root_cause_evidence"] = f"readable_no_hardcoded_c2:java={rec['non_aosp_java_count']};aosp_nfc={rec['aosp_nfc_java_count']};sos={len(rec['scanned_sos'])};cluster={row['cluster']}"

    rec["seconds"] = round(time.time() - t0, 3)
    return rec


# ----------------------- Directory Indexing & Prior Unmasked IP Bridge -----------------------

def build_dir_index(roots: list[Path], wanted_ids: set[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for r in roots:
        if not r.is_dir():
            continue
        try:
            for entry in r.iterdir():
                if not entry.is_dir():
                    continue
                name = entry.name
                if name in wanted_ids:
                    found.setdefault(name, str(entry))
                else:
                    tok = name.split("_", 1)[0].split(".", 1)[0]
                    if tok in wanted_ids:
                        found.setdefault(tok, str(entry))
                    elif len(name) >= 32 and name[:32] in wanted_ids:
                        found.setdefault(name[:32], str(entry))
        except OSError:
            continue
    return found


def load_prior_unmasked_hash_map(prior_out_dir: Path) -> dict[str, str]:
    mp: dict[str, str] = {}
    p = prior_out_dir / "LOCAL_ONLY_UNMASKED_ENDPOINTS.csv"
    if not p.is_file():
        return mp
    try:
        with p.open("r", encoding="utf-8-sig", errors="ignore") as f:
            for r in csv.DictReader(f):
                h = (r.get("host_unmasked") or "").strip().lower()
                if h:
                    mp[sha_str(h)] = h
    except Exception:
        pass
    return mp


# ----------------------- Aggregation, Exact IPv4 Reuse & Forensic ZIP Export -----------------------

def verify_zip_no_leaks(zip_path: Path) -> None:
    expected_members = {
        "ENDPOINT_COHORT_LEDGER.csv",
        "ENDPOINT_TABLE3_ROUTE_SUMMARY.csv",
        "ENDPOINT_MISSING_ATTRIBUTION_MATRIX.csv",
        "ENDPOINT_EVIDENCE_SAMPLES.json",
    }
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        if names != expected_members:
            raise RuntimeError(f"ZIP member mismatch! Expected {expected_members}, got {names}")
        for name in sorted(names):
            txt = zf.read(name).decode("utf-8", errors="ignore")
            if "LOCAL_ONLY_UNMASKED" in name.upper():
                raise RuntimeError(f"Forbidden local-only file inside transfer ZIP: {name}")
            txt_no_cidr = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.0/24\b", "<CIDR24>", txt)
            for m in IPV4_BARE_RE.finditer(txt_no_cidr):
                ip = m.group(1)
                if is_valid_public_ipv4(ip):
                    raise RuntimeError(f"LEAK DETECTED in {name}: unmasked public IPv4 {mask_ipv4(ip)}")
            if TG_BOT_TOKEN_RE.search(txt):
                raise RuntimeError(f"LEAK DETECTED in {name}: raw Telegram Bot token")
            for tm in re.finditer(r"sharedToken:=([^\s,;\"'\n]+)", txt, re.I):
                if "<REDACTED" not in tm.group(1):
                    raise RuntimeError(f"LEAK DETECTED in {name}: unredacted sharedToken")


def aggregate_and_export(records: list[dict], out_dir: Path, prior_unmasked_map: dict[str, str]) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    if len(records) != 2122:
        raise RuntimeError(f"Locked cohort integrity violation: expected 2,122 records, got {len(records)}")

    for r in records:
        for e in r["endpoints"]:
            if e["host_norm"].startswith("__SHA__"):
                real_h = prior_unmasked_map.get(e["host_sha256"])
                if real_h:
                    e["host_norm"] = real_h
                    if e["host_kind"] == "ipv4" and is_valid_public_ipv4(real_h):
                        e["display_host"] = mask_ipv4(real_h)
                        e["slash24"] = slash24_of(real_h)

    # 1. Local-only unmasked CSV (NEVER included in transfer ZIP!)
    local_unmasked_p = out_dir / "LOCAL_ONLY_UNMASKED.csv"
    with local_unmasked_p.open("w", encoding="utf-8-sig", newline="") as f:
        ucols = [
            "sample_id", "cohort", "route", "cluster", "in_old_1328", "final_status",
            "primary_hit_channel", "host_kind", "host_unmasked", "host_sha256",
            "slash24", "ports", "layers", "rules", "top_file", "decrypted_meta_json",
        ]
        w = csv.DictWriter(f, fieldnames=ucols)
        w.writeheader()
        for r in sorted(records, key=lambda x: (x["route"], x["sample_id"])):
            for e in r["endpoints"]:
                if e["category"] != "C2_CUSTOM_HOST":
                    continue
                ev0 = e["evidence"][0] if e["evidence"] else {}
                w.writerow({
                    "sample_id": r["sample_id"], "cohort": r["cohort"], "route": r["route"],
                    "cluster": r["cluster"], "in_old_1328": r["in_old_1328"],
                    "final_status": r["final_status"], "primary_hit_channel": r["primary_hit_channel"],
                    "host_kind": e["host_kind"], "host_unmasked": e["host_norm"],
                    "host_sha256": e["host_sha256"], "slash24": e["slash24"],
                    "ports": ";".join(e["ports"][:5]), "layers": ";".join(e["layers"]),
                    "rules": ";".join(e["rules"][:5]), "top_file": ev0.get("file", ""),
                    "decrypted_meta_json": json.dumps(e.get("decrypted_meta", {}), ensure_ascii=False) if e.get("decrypted_meta") else "",
                })

    # 2. Deliverable 1: ENDPOINT_COHORT_LEDGER.csv
    ledger_p = out_dir / "ENDPOINT_COHORT_LEDGER.csv"
    with ledger_p.open("w", encoding="utf-8-sig", newline="") as f:
        lcols = [
            "sample_id", "cohort", "route", "cluster", "in_old_1328", "old_status",
            "code_carrier", "mount_status", "package", "packers_detected", "cpaas_sdks_detected",
            "empty_config_stubs", "covered_e1", "final_status", "primary_hit_channel", "hit_layers",
            "custom_domain_count", "custom_ipv4_count", "custom_domains",
            "custom_masked_ips", "custom_host_sha256s", "abused_public_hosts",
            "oem_hosts", "root_cause_evidence", "seconds",
        ]
        w = csv.DictWriter(f, fieldnames=lcols)
        w.writeheader()
        for r in sorted(records, key=lambda x: (x["cohort"], x["route"], x["sample_id"])):
            custom_eps = [e for e in r["endpoints"] if e["category"] == "C2_CUSTOM_HOST"]
            cd = sorted({e["display_host"] for e in custom_eps if e["host_kind"] == "domain"})
            ci = sorted({e["display_host"] for e in custom_eps if e["host_kind"] == "ipv4"})
            ch = sorted({e["host_sha256"] for e in custom_eps})
            cl = sorted({ly for e in custom_eps for ly in e["layers"]})
            ab = sorted({e["display_host"] for e in r["endpoints"] if e["category"] == "ABUSED_PUBLIC_RELAY"})
            om = sorted({e["display_host"] for e in r["endpoints"] if e["category"] == "OEM_OVERLAP"})
            w.writerow({
                "sample_id": r["sample_id"], "cohort": r["cohort"], "route": r["route"],
                "cluster": r["cluster"], "in_old_1328": r["in_old_1328"], "old_status": r["old_status"],
                "code_carrier": r["code_carrier"], "mount_status": r["mount_status"], "package": r["package"],
                "packers_detected": ";".join(r["packers_detected"]),
                "cpaas_sdks_detected": ";".join(r["cpaas_sdks_detected"]),
                "empty_config_stubs": ";".join(r.get("empty_config_stubs", [])),
                "covered_e1": r["covered_e1"], "final_status": r["final_status"],
                "primary_hit_channel": r["primary_hit_channel"], "hit_layers": ";".join(cl),
                "custom_domain_count": len(cd), "custom_ipv4_count": len(ci),
                "custom_domains": ";".join(cd[:15]), "custom_masked_ips": ";".join(ci[:15]),
                "custom_host_sha256s": ";".join(ch[:15]), "abused_public_hosts": ";".join(ab[:10]),
                "oem_hosts": ";".join(om[:10]),
                "root_cause_evidence": sanitize_snippet(r["root_cause_evidence"], 240),
                "seconds": r["seconds"],
            })

    # 3. Deliverable 2: ENDPOINT_TABLE3_ROUTE_SUMMARY.csv
    def _route_stats(sub: list[dict], label: str) -> dict:
        tot = len(sub)
        old_cov = sum(1 for r in sub if r["in_old_1328"] == 1)
        prior_new = sum(1 for r in sub if r["final_status"] == "E1_PRIOR_VERIFIED")
        native_new = sum(1 for r in sub if r["final_status"] == "E1_NEW_NATIVE_XOR_DECRYPT")
        js_new = sum(1 for r in sub if r["final_status"] == "E1_NEW_JS_STATIC_UNPACK")
        other_new = sum(1 for r in sub if r["final_status"] == "E1_NEW_OTHER_DEEP_RECOVERY")
        final_cov = sum(1 for r in sub if r["covered_e1"] == 1)
        assert final_cov == old_cov + prior_new + native_new + js_new + other_new

        uniq_doms: set[str] = set()
        uniq_ips: set[str] = set()
        uniq_s24: set[str] = set()
        apk_ip_pairs: set[tuple[str, str]] = set()
        new_doms: set[str] = set()
        new_ips: set[str] = set()
        new_s24: set[str] = set()
        new_apk_ip_pairs: set[tuple[str, str]] = set()

        for r in sub:
            if r["covered_e1"] != 1:
                continue
            sid = r["sample_id"]
            is_new = (r["in_old_1328"] == 0)
            for e in r["endpoints"]:
                if e["category"] != "C2_CUSTOM_HOST":
                    continue
                ident = e["host_norm"]
                if e["host_kind"] == "domain":
                    uniq_doms.add(ident)
                    if is_new:
                        new_doms.add(ident)
                elif e["host_kind"] == "ipv4":
                    uniq_ips.add(ident)
                    apk_ip_pairs.add((sid, ident))
                    if e["slash24"]:
                        uniq_s24.add(e["slash24"])
                    if is_new:
                        new_ips.add(ident)
                        new_apk_ip_pairs.add((sid, ident))
                        if e["slash24"]:
                            new_s24.add(e["slash24"])

        denom = len(uniq_ips)
        numer = len(apk_ip_pairs)
        new_denom = len(new_ips)
        new_numer = len(new_apk_ip_pairs)
        return {
            "route": label, "total_apks": tot,
            "old_table3_covered": old_cov, "old_table3_pct": round(100.0 * old_cov / tot, 2) if tot else 0.0,
            "prior_verified_new": prior_new, "native_xor_new": native_new,
            "js_unpack_new": js_new, "other_deep_new": other_new,
            "net_gain_over_old": final_cov - old_cov,
            "final_covered_e1": final_cov, "final_covered_pct": round(100.0 * final_cov / tot, 2) if tot else 0.0,
            "remaining_missing": tot - final_cov,
            "unique_custom_domains": len(uniq_doms), "unique_custom_ipv4s": denom,
            "unique_custom_slash24s": len(uniq_s24),
            "ipv4_apk_pairs_numerator": numer, "ipv4_unique_denominator": denom,
            "ipv4_reuse_ratio": round(numer / denom, 4) if denom > 0 else 0.0,
            "new_only_unique_domains": len(new_doms), "new_only_unique_ipv4s": new_denom,
            "new_only_unique_slash24s": len(new_s24), "new_only_ipv4_apk_pairs": new_numer,
            "new_only_ipv4_reuse_ratio": round(new_numer / new_denom, 4) if new_denom > 0 else 0.0,
        }

    summary_rows = [_route_stats([r for r in records if r["route"] == rt], rt) for rt in ROUTES_ORDER]
    summary_rows.append(_route_stats(records, "TOTAL"))
    table3_p = out_dir / "ENDPOINT_TABLE3_ROUTE_SUMMARY.csv"
    with table3_p.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        for sr in summary_rows:
            w.writerow(sr)

    # 4. Deliverable 3: ENDPOINT_MISSING_ATTRIBUTION_MATRIX.csv
    matrix_rows: list[dict] = []
    for label in list(ROUTES_ORDER) + ["TOTAL"]:
        sub = records if label == "TOTAL" else [r for r in records if r["route"] == label]
        cov = sum(1 for r in sub if r["covered_e1"] == 1)
        row_m = {"route": label, "final_covered_e1": cov}
        miss_sum = 0
        for bkt in MISSING_BUCKETS_ORDER:
            cnt = sum(1 for r in sub if r["final_status"] == bkt)
            row_m[bkt] = cnt
            miss_sum += cnt
        row_m["total_missing"] = miss_sum
        row_m["row_total_check"] = cov + miss_sum
        assert cov + miss_sum == len(sub)
        matrix_rows.append(row_m)

    matrix_p = out_dir / "ENDPOINT_MISSING_ATTRIBUTION_MATRIX.csv"
    with matrix_p.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(matrix_rows[0].keys()))
        w.writeheader()
        for mr in matrix_rows:
            w.writerow(mr)

    # 5. Deliverable 4: ENDPOINT_EVIDENCE_SAMPLES.json
    by_status_samples: dict[str, list[dict]] = defaultdict(list)
    cluster_missing_breakdown: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    native_xor_stats = {
        "decrypted_e1_apks": sum(1 for r in records if r["final_status"] == "E1_NEW_NATIVE_XOR_DECRYPT"),
        "empty_config_stub_apks": sum(1 for r in records if r["covered_e1"] == 0 and r.get("empty_config_stubs")),
        "empty_config_stub_by_cluster": dict(Counter(r["cluster"] for r in records if r["covered_e1"] == 0 and r.get("empty_config_stubs")).most_common()),
        "non_empty_xor_failed_apks": sum(1 for r in records if r["covered_e1"] == 0 and any("xor_decrypt_failed" in x for x in r["native_dec_notes"])),
    }

    for r in sorted(records, key=lambda x: (x["final_status"], x["route"], x["cluster"], x["sample_id"])):
        st = r["final_status"]
        if r["covered_e1"] == 0:
            cluster_missing_breakdown[f"{r['route']} | {r['cluster'] or '<no_cluster>'}"][st] += 1
        cur_list = by_status_samples[st]
        seen_clusters = {x["cluster"] for x in cur_list}
        if len(cur_list) < 12 and (r["cluster"] not in seen_clusters or len(cur_list) < 5):
            custom_eps = [e for e in r["endpoints"] if e["category"] == "C2_CUSTOM_HOST"]
            ep_previews = []
            for e in custom_eps[:3]:
                ev0 = e["evidence"][0] if e["evidence"] else {}
                meta_clean = {}
                for mk, mv in (e.get("decrypted_meta") or {}).items():
                    if any(s in mk.lower() for s in ("token", "secret", "pass", "key")):
                        meta_clean[mk] = "<REDACTED>"
                    elif mk.lower() == "host" and is_valid_public_ipv4(mv):
                        meta_clean[mk] = mask_ipv4(mv)
                    else:
                        meta_clean[mk] = sanitize_snippet(str(mv), 80)
                ep_previews.append({
                    "host_kind": e["host_kind"], "display_host": e["display_host"],
                    "host_sha256": e["host_sha256"], "slash24": e["slash24"],
                    "ports": e["ports"][:3], "layers": e["layers"], "rules": e["rules"][:3],
                    "file": ev0.get("file", ""), "snippet": sanitize_snippet(ev0.get("snippet", ""), 200),
                    "decrypted_meta_redacted": meta_clean,
                })
            cur_list.append({
                "sample_id": r["sample_id"], "route": r["route"], "cluster": r["cluster"],
                "package": r["package"], "code_carrier": r["code_carrier"],
                "packers_detected": r["packers_detected"], "cpaas_sdks_detected": r["cpaas_sdks_detected"],
                "empty_config_stubs": r.get("empty_config_stubs", []),
                "primary_hit_channel": r["primary_hit_channel"],
                "root_cause_evidence": sanitize_snippet(r["root_cause_evidence"], 220),
                "native_dec_notes": [sanitize_snippet(x, 120) for x in r["native_dec_notes"][:2]],
                "js_unpack_notes": [sanitize_snippet(x, 120) for x in r["js_unpack_notes"][:2]],
                "custom_endpoints_preview": ep_previews,
            })

    new_host_counter: dict[tuple[str, str, str], dict] = {}
    for r in records:
        if r["in_old_1328"] == 1 or r["covered_e1"] != 1:
            continue
        for e in r["endpoints"]:
            if e["category"] != "C2_CUSTOM_HOST":
                continue
            k = (e["host_kind"], e["display_host"], e["host_sha256"])
            g = new_host_counter.setdefault(k, {
                "host_kind": e["host_kind"], "display_host": e["display_host"],
                "host_sha256": e["host_sha256"], "slash24": e["slash24"],
                "apk_ids": set(), "routes": set(), "layers": set(), "rules": set(),
            })
            g["apk_ids"].add(r["sample_id"])
            g["routes"].add(r["route"])
            g["layers"].update(e["layers"])
            g["rules"].update(e["rules"])

    top_new_hosts = [
        {
            "host_kind": g["host_kind"], "display_host": g["display_host"],
            "host_sha256": g["host_sha256"], "slash24": g["slash24"],
            "new_apk_count": len(g["apk_ids"]), "routes": sorted(g["routes"]),
            "layers": sorted(g["layers"]), "rules": sorted(g["rules"])[:4],
        }
        for g in sorted(new_host_counter.values(), key=lambda x: (-len(x["apk_ids"]), x["display_host"]))[:80]
    ]

    evidence_obj = {
        "tool_name": TOOL_NAME,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_totals": {
            "locked_total": len(records),
            "mounted_dirs": sum(1 for r in records if r["mount_status"] == "mounted"),
            "status_counts": dict(Counter(r["final_status"] for r in records).most_common()),
            "native_xor_accounting": native_xor_stats,
            "table3_total_row": summary_rows[-1],
            "missing_matrix_total_row": matrix_rows[-1],
            "errors_total": sum(len(r["errors"]) for r in records),
        },
        "top_newly_recovered_hosts_masked": top_new_hosts,
        "remaining_missing_by_cluster": {
            k: dict(v) for k, v in sorted(cluster_missing_breakdown.items(), key=lambda kv: -sum(kv[1].values()))
        },
        "representative_samples_by_final_status": dict(by_status_samples),
    }

    ev_p = out_dir / "ENDPOINT_EVIDENCE_SAMPLES.json"
    ev_p.write_text(json.dumps(evidence_obj, ensure_ascii=False, indent=2), encoding="utf-8")

    zip_p = out_dir / "ENDPOINT_REPORT.zip"
    with zipfile.ZipFile(zip_p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for pf in (ledger_p, table3_p, matrix_p, ev_p):
            zf.write(pf, arcname=pf.name)

    verify_zip_no_leaks(zip_p)
    return evidence_obj["corpus_totals"]


# ----------------------- Built-in Self-Test Suite -----------------------

def run_self_tests() -> None:
    for name in ("java.vm.name", "schemas.android.com", "example.com", "google.com"):
        assert classify_domain(name, from_url=False) is None
    key = bytes(range(1, 33))
    text = b"host:=192.0.2.25\nport:=443\nmode:=reader\ntls:=true\n"
    cipher = bytes(b ^ key[i % 32] for i, b in enumerate(text))
    result = decrypt_native_xor_config(cipher, [key + bytes(16)])
    assert result is not None and result[0]["host"] == "192.0.2.25"
    assert result[0]["port"] == "443"
    assert fold_js_string_concats('"hello" + "world"') == '"helloworld"'
    assert mask_ipv4("192.0.2.25") == "192.0.2.xxx"
    print("Endpoint recovery self-tests passed.")


# ----------------------- Main CLI -----------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="CrossRepFlow Static Endpoint Recovery & Forensic Attribution")
    ap.add_argument("--audit", type=Path, help="Corresponding research audit JSON")
    ap.add_argument("--self-test", action="store_true", help="Run built-in unit tests and exit")
    ap.add_argument("--roots", nargs="*", default=None, help="Override decompiled APK root directories")
    ap.add_argument("--prior-out", default=DEFAULT_PRIOR_OUT, help="Path to prior output directory")
    ap.add_argument("--out", default="results/crossrepflow_endpoint", help="Output directory")
    ap.add_argument("--workers", type=int, default=min(48, max(4, (os.cpu_count() or 8))))
    ap.add_argument("--max-sec-per-apk", type=int, default=90)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        run_self_tests()
        return 0

    if not args.audit:
        ap.error("--audit is required for corpus analysis; see dataset/README.md")
    os.environ["CROSSREPFLOW_AUDIT"] = str(args.audit.expanduser().resolve())
    global _AUDIT_CACHE
    _AUDIT_CACHE = None
    t_start = time.time()
    audit = load_audit()
    roster_dicts = [
        {
            "sample_id": r[0], "cohort": r[1], "route": r[2], "cluster": r[3],
            "in_old_1328": r[4], "old_status": r[5], "code_carrier": r[6],
            "audit_bucket": r[7], "cond_union": r[8], "primary_layer": r[9],
        }
        for r in audit["roster"]
    ]
    assert len(roster_dicts) == 2122

    roots = [Path(x) for x in (args.roots if args.roots else DEFAULT_SERVER_B_ROOTS)]
    wanted_ids = {r["sample_id"] for r in roster_dicts}
    dir_map = build_dir_index(roots, wanted_ids)
    print(f"[CrossRepFlow] Locked cohort: {len(roster_dicts)} APKs | Mounted dirs found: {len(dir_map)}/{len(roster_dicts)}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    ckpt_path = out_dir / "checkpoint_records.jsonl"

    done_records: dict[str, dict] = {}
    if not args.force and ckpt_path.is_file():
        with ckpt_path.open("r", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    obj = json.loads(ln)
                    if obj.get("sample_id") in wanted_ids:
                        done_records[obj["sample_id"]] = obj
                except json.JSONDecodeError:
                    continue
        print(f"[CrossRepFlow] Resumed from checkpoint: {len(done_records)}/{len(roster_dicts)}")
    elif args.force and ckpt_path.is_file():
        ckpt_path.unlink()

    pending_tasks = [
        (row, dir_map.get(row["sample_id"], ""), args.max_sec_per_apk)
        for row in roster_dicts
        if row["sample_id"] not in done_records
    ]

    if pending_tasks:
        print(f"[CrossRepFlow] Processing {len(pending_tasks)} APKs with {args.workers} workers...")
        with ckpt_path.open("a", encoding="utf-8") as ckpt_f:
            with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as ex:
                done_cnt = len(done_records)
                for rec in ex.map(analyze_one_apk, pending_tasks, chunksize=4):
                    done_records[rec["sample_id"]] = rec
                    ckpt_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    done_cnt += 1
                    if done_cnt % 100 == 0 or done_cnt == len(roster_dicts):
                        ckpt_f.flush()
                        e1_now = sum(1 for x in done_records.values() if x["covered_e1"] == 1)
                        xor_now = sum(1 for x in done_records.values() if x["final_status"] == "E1_NEW_NATIVE_XOR_DECRYPT")
                        js_now = sum(1 for x in done_records.values() if x["final_status"] == "E1_NEW_JS_STATIC_UNPACK")
                        print(
                            f"  [{done_cnt:4d}/{len(roster_dicts)}] elapsed={time.time()-t_start:6.1f}s | "
                            f"E1_total={e1_now} | native_xor={xor_now} | js_unpack={js_now}",
                            flush=True,
                        )

    ordered_records = [done_records[r["sample_id"]] for r in roster_dicts]
    prior_unmasked_map = load_prior_unmasked_hash_map(Path(args.prior_out))
    totals = aggregate_and_export(ordered_records, out_dir, prior_unmasked_map)

    t3 = totals["table3_total_row"]
    nx = totals["native_xor_accounting"]
    print("\n" + "=" * 80)
    print(f"[CrossRepFlow] Elapsed: {time.time() - t_start:.1f}s | Locked Total: {totals['locked_total']}")
    print(f"  Old Table 3 Baseline : {t3['old_table3_covered']} / {t3['total_apks']} ({t3['old_table3_pct']}%)")
    print(f"  + Prior Verified/Yunhui : +{t3['prior_verified_new']}")
    print(f"  + Native XOR Dec  : +{t3['native_xor_new']}  (0B/stub={nx['empty_config_stub_apks']}, non-empty failed={nx['non_empty_xor_failed_apks']})")
    print(f"  + JS Static Unpk  : +{t3['js_unpack_new']}")
    print(f"  + Other Deep      : +{t3['other_deep_new']}")
    print(f"  FINAL COVERED (E1)   : {t3['final_covered_e1']} / {t3['total_apks']} ({t3['final_covered_pct']}%)")
    print(f"  Unique Custom Domains: {t3['unique_custom_domains']} | Unique IPv4s: {t3['unique_custom_ipv4s']} | /24s: {t3['unique_custom_slash24s']}")
    print(f"  Exact IPv4 Reuse     : {t3['ipv4_apk_pairs_numerator']} / {t3['ipv4_unique_denominator']} = {t3['ipv4_reuse_ratio']}")
    print(f"  Remaining Missing    : {totals['missing_matrix_total_row']}")
    print(f"  Local Unmasked Only  : {out_dir / 'LOCAL_ONLY_UNMASKED.csv'}  (RESTRICTED LOCAL OUTPUT)")
    print(f"  Local Report ZIP    : {out_dir / 'ENDPOINT_REPORT.zip'}  (IP/TOKEN CHECK PASSED)")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
