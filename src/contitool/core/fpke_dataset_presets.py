"""Verified factory FPK_E Partition 2 dataset presets and ROM derivative tables.

Extracted from official Continental MQB FPK_E SWDL Partition 2 packages (`1703`) and CFlash ROM tables.
Contains ONLY functional fuel-tank curves (`0x0E..0x1D`), vehicle carline (`0x3B +0x35`), and vehicle
threshold/coding-mask parameters (`0x20`, `0x22`, `0x3A`, `0x3C`, `0x3D`). Zero personal/immo/CP data.
"""

from __future__ import annotations

import base64
import hashlib
import json
import zlib
from functools import lru_cache
from typing import Any

PRESETS_ZLIB_SHA256 = 'a6d2b3fb2276e31ab42882ff20b98b08ed5a73cf73274ce485d04f8873e14ad5'

_PRESETS_B85 = (
    'c-rk<OLN;e68<kb`+)Z&x2@f&z0Ga+l1jM%5KN^e8_zh8Jxt}l@7HKjlqETqHMOy1Laeq#hyuZGd_bf7BmL**^KW-Uy2YOl>5tp;'
    '>DIdUn>T-MO1l5};Zwc6zx(gzjlbEvub=9D`tsrK)8@@4eExX%WplInJ>7q~{q*%ex!$AHx_?F`d=&WRzP{%}|NblXK7Y;m<6Zgf'
    'Gu153=FQu;>Sm({A*_H@Asi%VAxaRU8WdI`l@b!i$W(+3Mo8y`v{Z)AbPRqjBK?l)z#mzJ&<cWg<4`A#30{bV&lPnG{8nTkr4njH'
    '{i79fKwUAQUYtXs{^GbkhdNGug%jofQ6DbR;gSRP3ob$7a>gW-4no<vzR{|%FEv|<uaYzhs<qISH$LpPQVA1W^2(!nI?Cdl%SL6g'
    '+JxT)t+X=EI2BZA<q35;A6&&|$O=Mi-o3loNIP2|C3><NNir-$Ws$H530a#Y6c$*#$+-8DLAGYeCpMf*X{bj;6;h$L$<{hqxwoXT'
    'X;cmp=f$yT+E&nMa77{sjT5?Y^k@hP)GfRh(o3OS7TQ^Kz8w)4@j7lTwu+mqLaNoCvE#`qxU!*8|C#Uztr%RXj6x5CP#Kyu1@FL='
    'N{q=FkH%aFetrfXp(06`JQa_6u%g*YVJuzn=yf)u%jjbh9(`OkD%0rEUU)^8<&F9^;n7tpKg6Sd43C0k2rOutBr$;{2$nL*xp*Wj'
    'q5|O2t27+JBO0M;RHjiM$J${L6jhhdOnIGnJZ3GnO4ykn4Mrqu`N}W?ia0PP8y-=O4m>hKThijHY4lPftc87aqX+Y&B5k5f=V^Y#'
    'dq8~|$5fh32cC1$71WU1TqrZ@_ld1e^Jgwgeb<0TJGmD#9-*FCCrr-u#X-A$(a8;4JVxp`=$+N;9ScS^SnGldTRiGzqdu%$!*L<o'
    '>Y~duKf=$zuTXx7$GDG2!x9V2pjZT10|HN{2?p&ZDX^T2N5Ud`Ms0qScC_PyM~j}ApiYJJB^*P?5+-M9^P{=i`SGZ=npKpT=SOG('
    'z9-L*YMLKWHj+gmG%_$A6GkU=2da?Jr2NR(+4oo1I6sO#JXUt_ifw)DL_8YmICgN-`JMUE>S(pib~`^hziiFIu&W)N+?yXUc-n!='
    '5AdkuJ{~8DlaxuuNhIL{0<WmaJWrmB$7*@*+q}DZ>#zuOGAWxZv_K_MQRgJT?rLYjqc&mPs~L48qfX=9LFq|NsIv>|4D^&eke1O6'
    'AR~>5M^Lv`uk<n0WmeB=sM8H~8P>87y;3V}v~i0%yKGwv17Al_mmBU5P^X_j9r-KGXDKXjuBA+icM5N~$+@U&z7LJu(T+(U!CSa;'
    'yzN<owQhE2xt%CV$Q+d+kCWEqEh?jdH%J7=BCr=Kdz}L?8Y6qEa}<TvJrC-mXpEZ1%rr%1fZ-ZA8dD&&qBKLpbX$jndR<W&a@q%8'
    'L~mDtq=|?H^N&`65AZg&sEqX1*B!hmgO#Bh=(x%2tjk8<s{}ArZ^^d6tC+k_EhFmE-X7v@j>@Rgyt}Q}IY(uxV3DPHeH0mK5)I2R'
    '$+>tlv2~Ibl?jQx&KYk2VsPWNdX=I`<1*QhqAp|&dS|WAQJ0m@M?by3OL(#6{WC59b6UoDTc!%en|K8;)_Ul8TPfb+1>)`buG=fa'
    'qn_7yyB-6LLMpJO$Y&%kCBk1EjgWI$fMk@9ymCoeITIcBG&UzO;Wpo9DaTSncu{5DE2rtWz$H?9<)&>#%O96h=}=lL98OUwo}2KZ'
    'Yk+$+b+@#4AwvtMH&N5Fh5~AEe)VI=H|JTgH(4iT(DAHBb3~1&zNo2&9Y0CVB%DrmPV6#Rjyk6?7cmy}Kdka>)y4+b95jim3>5bh'
    'PE2bxyx_BkF<=SMmWi2Nv1WvJK6$gj(wvOtsSO@~ofZ)eGWKwkh2uEFYcx2cSlZfDmIwNJ+SlZa2A;YCYL$6VnL~C?Jfam#VR90v'
    '-Wf`1a(J%A%`3$V6d5K(bRtPtK%o`Y3~yU-Gc~i(^`LRsGuUrwWT`3iL!AZn)K*)Sl+KVXb)u$LqbAvoAYIeq3oao#4n8|*V3;(8'
    'n)y2B02D2fk}pHj&Xj_slx1ttLX^(Jn`l;12FK&GFJw*ZM?zb(Pm+~&+<G2bj+Ua`<X$%uChmi<hiUNe9R4MfwqOdEyT^M}Qy(dj'
    'YBDm2G<Ec;2VlcWz3DS?5hp{ozn^=HYyC?JT#6R@k%5GisoT#e@nPG_+$S_UJK?c{_gHTR`b;7?R_8|w)JG9WGJ1efEZmSu>?Cga'
    'JdZXwTWVcF(kjXs+9v=h2PDHx^cjjqspRaPZS9NPP6AZZsL7QtS*v50W~l>w|9<n3o>9NvT4&FuXIQ3Z{B4(?@yowDKcn+AIzOZH'
    'Gde$`^D{a>qw_O5Kcn+AIzOZHGde$`^D{a>qw_O5Kcn+AIzOZHGde$`=XX0lqw_O5KcnNV^D{a>qw_O5KVy%dk$%k2h<?bOpV9dl'
    'uaBQ`SH7fgAJVO@;((puPGe{MBA(CA=-H<=WuI)%K3!h+X<=vd?9;lkPlxP`7s@`t6W!*Wws=hJpwdhb$o;iEa?kQ=^HN)OM$b#F'
    'EH8D)&bWZQ)Bzsp9K@8wv1451_2#WakL#^8t|u=ft~awY9*d?+^ZKIcs-teDsM8mpy?Tv!GaYX$#hbl`Y_WcAc<bzpwc@R_GhRaL'
    'ot?2(ymfZQ1zP1ScE)_y-b`F*ce%~%2@0(lky@7Kud*|ev`>|v&CZySM9EwFuCp^Pl$}vKJEOBRE`y!%`RniXKGQ!p(cgvxeug=T'
    'pP~Q#k7xaJ6QifxN#wC7L`L&Ky|hm0V3;tWM+FM-LmU)f65nnyq=)HXC|Q_+KT~~?ax!$QhUcWh{6G%6^;%PE8Sj)g^{7h{#)z7i'
    't}DG9IrX%En?}H}vAyyBhd1kETA?fnJvbwnuyb>YH0^;J#TUNS8%LC7qtuYBUeT`z$dqcL8w02-OR5V^IDwu~Sh8T5)4;_3&|;xw'
    '<Vhy1t8>#&(eQ&X#HdOxF1omLvwq~%mnC*fZMTJ}To%FLq<p$sdd5*}J)~#QjXg&no-yA#WjQ$yi)n3yhVFC#hUm5@VEF)#Yh1Xb'
    'W%xM@k4giNc8kZfV?pPLhtY14lEye3k(O<K90TEQFCDBN$D_X#JjP&hIsuPr5lRR9D}Q*#zO^3GGfd>9IK2P%5U4!e$TsE$kBYIU'
    'N1_};=#f7(r|CU<hF)(V;Q>9P<yA2K>r)>tMdM^`w=rt({jgN4w8<`c>Syz#P=;lj=1k+Q_lNWhx{1;Ir|B6cuwVtzBzcxnSw_dQ'
    'rA=9uvmY*{=Z8yqpYszBm%_1xu~`U@<5lDF&|00IvF^ZLr)RvJ?mInWt*GntjF-@Qr)R7cZ=Ig;5?b%{jJ4ve(=%Q|>z$slR=jn3'
    '#sylX(=#rSo-xq^`ad`M3G@u=sy~^Y;W|Czs_7Z^>#hDK&ZcKP^YIy-pYhl0>->z)&p64w>->z)&*=P&&d*q1B%$*&IzQtiJa&FY'
    'kL*2+>~(&|%jv%JGuDc_&d+!Wt#^LLTJhHT884yr&d*pY-a0?yCA8l88EeH`=Vx4?RXRVT^E1}{_>9ia==_YQ_!-~-2XWiG<N'
)

# Verified 15x14 car-derivative ROM table (8-slot FPK_E, SW 1703/1711, right after UTF-16LE "CONTINENTAL\0").
ROM_TABLE_8SLOT_ROWS = 15
ROM_TABLE_8SLOT_COLS = 14
ROM_TABLE_8SLOT_HEX = (
    '1d084dffffffffffffffffffffff'
    '39174c4effffffffffffffffffff'
    '9798ffffffffffffffffffffffff'
    '505152533655565765666764696a'
    '2c2dffffffffffffffffffffffff'
    '54585968ffffffffffffffffffff'
    '28295a5b5cffffffffffffffffff'
    '30315e6062638dffffffffffffff'
    '0effffffffffffffffffffffffff'
    '75ffffffffffffffffffffffffff'
    '7374ffffffffffffffffffffffff'
    '0f19ffffffffffffffffffffffff'
    '6f700718ffffffffffffffffffff'
    '9b9c9fa0ffffffffffffffffffff'
    '78ffffffffffffffffffffffffff'
)

# Verified 29x16 car-derivative ROM table (32-slot FPK_E, Audi 83A SW 6170, right after UTF-16LE "CONTINENTAL\0").
ROM_TABLE_32SLOT_ROWS = 29
ROM_TABLE_32SLOT_COLS = 16
ROM_TABLE_32SLOT_HEX = (
    '1d084d73aab27e7d848affffffffffff'
    '39174c4e86b3ffffffffffffffffffff'
    '9798ffffffffffffffffffffffffffff'
    '366469ffffffffffffffffffffffffff'
    '2c2d5fffffffffffffffffffffffffff'
    '54585968ff6a6b6cffffffffffffffff'
    '28295a5b5cffffffffffffffffffffff'
    '30315e60ffffffffffffffffffffffff'
    '0effffffffffffffffffffffffffffff'
    'ff6fff81030fbbae82bc19787f74ff71'
    '7dffffffffffffffffffffffffffffff'
    '0f19ffffffffffffffffffffffffffff'
    '6f7081180fb10380b0ffffffffffffff'
    '9b9c9fa0ffffffffffffffffffffffff'
    '78ffffffffffffffffffffffffffffff'
    '717281ffabffff80ffffffffffffffff'
    '5d612e8effffffffffffffffffffffff'
    'ff71ffffff74ffffffffffffffffffff'
    '7effffffffffffffffffffffffffffff'
    '7fffffffffffffffffffffffffffffff'
    '7a85ffffffffffffffffffffffffffff'
    '84ffffffffffffffffffffffffffffff'
    'c0ffffffffffffffffffffffffffffff'
    'bfffffffffffffffffffffffffffffff'
    'bdbeffffffffffffffffffffffffffff'
    '305effffffffffffffffffffffffffff'
    '30312860ffffffffffffffffffffffff'
    '305e29ffffffffffffffffffffffffff'
    '31ffffffffffffffffffffffffffffff'
)


@lru_cache(maxsize=1)
def load_factory_presets_raw() -> dict[str, dict[str, Any]]:
    comp = base64.b85decode(_PRESETS_B85)
    if hashlib.sha256(comp).hexdigest() != PRESETS_ZLIB_SHA256:
        raise RuntimeError("Built-in FPK_E dataset preset table is corrupted")
    return json.loads(zlib.decompress(comp).decode("utf-8"))
