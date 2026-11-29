package com.rootvodka.probe;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.util.Log;
import android.content.pm.PackageManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

// RootVodka probe v0 — runs each app-accessible detection check from an ordinary
// unprivileged app (untrusted_app SELinux domain, own mount namespace, targetSdk 36)
// and logs: RV|<check>|<RESULT>|<detail>
public class Probe extends Activity {
    static final String T = "RV";
    static void log(String check, String res, String detail){ Log.i(T, check+"|"+res+"|"+detail); }

    @Override protected void onCreate(Bundle b){
        super.onCreate(b);
        log("device","INFO", Build.MANUFACTURER+"/"+Build.MODEL+" sdk="+Build.VERSION.SDK_INT+" tags="+Build.TAGS);
        try { RootBeerReplica.run(this); } catch(Throwable t){ log("rootbeer","INCONCLUSIVE", t.toString()); }
        try { attestation(); } catch(Throwable t){ log("attestation","INCONCLUSIVE", t.toString()); }
        try { mounts(); } catch(Throwable t){ log("mounts","INCONCLUSIVE", t.toString()); }
        try { rwpaths(); } catch(Throwable t){ log("rwpaths","INCONCLUSIVE", t.toString()); }
        try { maps(); } catch(Throwable t){ log("maps","INCONCLUSIVE", t.toString()); }
        try { suFiles(); } catch(Throwable t){ log("su_files","INCONCLUSIVE", t.toString()); }
        try { rootPkgs(); } catch(Throwable t){ log("root_pkgs","INCONCLUSIVE", t.toString()); }
        try { props(); } catch(Throwable t){ log("props","INCONCLUSIVE", t.toString()); }
        try { selinux(); } catch(Throwable t){ log("selinux","INCONCLUSIVE", t.toString()); }
        try { hiddenApi(); } catch(Throwable t){ log("hiddenapi","INCONCLUSIVE", t.toString()); }
        log("done","OK","");
        finish();
    }

    // ---------- A) hardware key attestation ----------
    void attestation() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
        try { ks.deleteEntry("rv"); } catch(Exception e){}
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC","AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("rv", KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge("rootvodka-challenge".getBytes())
            .build();
        kpg.initialize(spec); kpg.generateKeyPair();
        Certificate[] chain = ks.getCertificateChain("rv");
        X509Certificate leaf = (X509Certificate) chain[0];
        byte[] ext = leaf.getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
        if (ext == null){ log("attestation","NO_EXTENSION","chainLen="+chain.length); return; }
        byte[] kd = tlvValue(ext, 0);                 // unwrap OCTET STRING -> KeyDescription SEQUENCE bytes (incl header)
        int secLevel = attSecurityLevel(kd);
        int[] rot = rootOfTrust(kd);                  // {deviceLocked, verifiedBootState} or null
        String bs = (rot==null)? "?" : vbName(rot[1]);
        String dl = (rot==null)? "?" : (rot[0]==1?"true":"false");
        log("attestation", secName(secLevel), "chainLen="+chain.length+",deviceLocked="+dl+",verifiedBootState="+bs);
    }
    static String secName(int v){ if(v==0)return "SOFTWARE"; if(v==1)return "TRUSTED_ENVIRONMENT"; if(v==2)return "STRONGBOX"; return "LVL"+v; }
    static String vbName(int v){ if(v==0)return "Verified"; if(v==1)return "SelfSigned"; if(v==2)return "Unverified"; if(v==3)return "Failed"; return "VB"+v; }

    // minimal DER helpers
    static int lenAt(byte[] b, int p){ int l=b[p+1]&0xff; if(l<0x80) return 2; int n=l&0x7f; return 2+n; } // header size
    static int lenVal(byte[] b, int p){ int l=b[p+1]&0xff; if(l<0x80) return l; int n=l&0x7f; int v=0; for(int i=0;i<n;i++) v=(v<<8)|(b[p+2+i]&0xff); return v; }
    // return the VALUE bytes of the idx-th TLV starting at p (idx=0 => first)
    static byte[] tlvValue(byte[] b, int p){
        int hs=lenAt(b,p); int ln=lenVal(b,p);
        byte[] out=new byte[ln]; System.arraycopy(b,p+hs,out,0,ln); return out;
    }
    // KeyDescription = SEQUENCE { attestationVersion INT, attestationSecurityLevel ENUM, ... }
    static int attSecurityLevel(byte[] kd){
        int p=0; // kd begins with SEQUENCE tag 0x30
        int hs=lenAt(kd,p); int c=p+hs;               // into sequence content
        // first element: INTEGER attestationVersion
        int ihs=lenAt(kd,c); int iln=lenVal(kd,c); c=c+ihs+iln;
        // second element: ENUMERATED attestationSecurityLevel
        if((kd[c]&0xff)==0x0a){ return kd[c+2]&0xff; }
        return -1;
    }
    // find RootOfTrust [704] EXPLICIT = BF 85 40, parse inner SEQUENCE {verifiedBootKey OCTET, deviceLocked BOOL, verifiedBootState ENUM}
    static int[] rootOfTrust(byte[] b){
        int idx=-1;
        for(int i=0;i+3<b.length;i++){ if((b[i]&0xff)==0xbf && (b[i+1]&0xff)==0x85 && (b[i+2]&0xff)==0x40){ idx=i; break; } }
        if(idx<0) return null;
        int p=idx+3;                                  // after tag bytes: length of explicit wrapper
        int whs=0; { int l=b[p]&0xff; whs=(l<0x80)?1:1+(l&0x7f); }
        p=p+whs;                                      // now at inner SEQUENCE (0x30)
        int shs=lenAt(b,p); int c=p+shs;              // into RootOfTrust sequence
        // verifiedBootKey OCTET STRING -> skip
        int khs=lenAt(b,c); int kln=lenVal(b,c); c=c+khs+kln;
        int deviceLocked=-1, vbs=-1;
        if((b[c]&0xff)==0x01){ deviceLocked=(b[c+2]!=0)?1:0; c=c+3; }    // BOOLEAN
        if((b[c]&0xff)==0x0a){ vbs=b[c+2]&0xff; }                        // ENUMERATED
        return new int[]{deviceLocked, vbs};
    }

    // ---------- B) mount-namespace analysis (own /proc/self/mounts) ----------
    void mounts() throws Exception {
        List<String> hits=new ArrayList<String>(); int n=0;
        BufferedReader r=new BufferedReader(new FileReader("/proc/self/mounts"));
        String line; while((line=r.readLine())!=null){ n++;
            String low=line.toLowerCase();
            if(low.contains("magisk")||low.contains("ksu")||low.contains("apatch")||low.contains("debug_ramdisk")) hits.add(trim(line));
            else {
                String[] f=line.split(" ");
                if(f.length>=3){ String mp=f[1]; String fs=f[2];
                    if((mp.startsWith("/system")||mp.startsWith("/vendor")||mp.startsWith("/product")||mp.equals("/"))
                        && (fs.equals("overlay")||fs.equals("tmpfs"))) hits.add(trim(line)); }
            }
        }
        r.close();
        log("mounts", hits.isEmpty()?"CLEAN":"DETECTED", "lines="+n+"; "+join(hits,5));
    }
    void rwpaths() throws Exception {
        String[] guard={"/system","/system/bin","/system/xbin","/vendor","/product","/sbin","/etc"};
        List<String> hits=new ArrayList<String>();
        BufferedReader r=new BufferedReader(new FileReader("/proc/self/mounts"));
        String line; while((line=r.readLine())!=null){ String[] f=line.split(" ");
            if(f.length>=4){ String mp=f[1]; String opt=f[3];
                for(int i=0;i<guard.length;i++){ if(mp.equals(guard[i]) && opt.startsWith("rw")){ hits.add(mp); } } } }
        r.close();
        log("rwpaths", hits.isEmpty()?"CLEAN":"DETECTED", join(hits,10));
    }

    // ---------- D) injected-module scan (own /proc/self/maps) ----------
    void maps() throws Exception {
        String[] bad={"frida","gum-js","gadget","zygisk","magisk","/apatch","riru","lspd","xposed","substrate","libmemtrack_real"};
        List<String> hits=new ArrayList<String>();
        BufferedReader r=new BufferedReader(new FileReader("/proc/self/maps"));
        String line; while((line=r.readLine())!=null){ String low=line.toLowerCase();
            for(int i=0;i<bad.length;i++){ if(low.contains(bad[i])){ hits.add(bad[i]); break; } } }
        r.close();
        log("maps", hits.isEmpty()?"CLEAN":"DETECTED", dedup(hits));
    }

    // ---------- legacy: su/magisk/busybox file existence over fixed paths ----------
    void suFiles(){
        String[] paths={"/system/bin/","/system/xbin/","/sbin/","/su/bin/","/system/sbin/","/vendor/bin/","/data/local/xbin/","/data/local/bin/","/system/bin/.ext/","/magisk/.core/bin/","/data/adb/"};
        String[] names={"su","magisk","busybox","ksud","apd"};
        List<String> found=new ArrayList<String>();
        for(int i=0;i<paths.length;i++) for(int j=0;j<names.length;j++){ File f=new File(paths[i]+names[j]); try{ if(f.exists()) found.add(paths[i]+names[j]); }catch(Throwable t){} }
        log("su_files", found.isEmpty()?"CLEAN":"DETECTED", join(found,10));
    }

    // ---------- legacy: root-manager package via getPackageInfo (proves Android-11 visibility FN) ----------
    void rootPkgs(){
        String[] pkgs={"com.topjohnwu.magisk","me.weishu.kernelsu","me.bmax.apatch","eu.chainfire.supersu","io.github.vvb2060.magisk","org.lsposed.manager","io.github.vvb2060.keyattestation"};
        PackageManager pm=getPackageManager();
        List<String> found=new ArrayList<String>(); List<String> nf=new ArrayList<String>();
        for(int i=0;i<pkgs.length;i++){ try{ pm.getPackageInfo(pkgs[i],0); found.add(pkgs[i]); }catch(PackageManager.NameNotFoundException e){ nf.add(pkgs[i]); }catch(Throwable t){} }
        log("root_pkgs", found.isEmpty()?"CLEAN(none visible)":"DETECTED", "found="+join(found,10)+" | NameNotFound="+join(nf,10));
    }

    // ---------- props / verified-boot (via exec getprop, unprivileged) ----------
    void props() throws Exception {
        String[] keys={"ro.debuggable","ro.secure","ro.build.tags","ro.boot.verifiedbootstate","ro.boot.flash.locked","ro.boot.vbmeta.device_state","sys.oem_unlock_allowed","ro.boot.veritymode"};
        Process p=Runtime.getRuntime().exec("getprop");
        BufferedReader r=new BufferedReader(new InputStreamReader(p.getInputStream()));
        StringBuilder sb=new StringBuilder(); String line;
        while((line=r.readLine())!=null){ for(int i=0;i<keys.length;i++){ if(line.startsWith("["+keys[i]+"]")){ int c=line.indexOf("]: ["); if(c>0){ String v=line.substring(c+4, line.length()-1); sb.append(keys[i]).append("=").append(v).append(" "); } } } }
        r.close();
        log("props","INFO", sb.toString().trim());
    }

    // ---------- own SELinux context ----------
    void selinux() throws Exception {
        BufferedReader r=new BufferedReader(new FileReader("/proc/self/attr/current"));
        String ctx=r.readLine(); r.close();
        log("selinux","INFO", ctx==null?"?":ctx.trim());
    }

    // ---------- hidden-api relaxation (EXPERIMENTAL, low confidence) ----------
    void hiddenApi() {
        try {
            Class<?> vm = Class.forName("dalvik.system.VMRuntime");
            Method m = vm.getDeclaredMethod("getRuntime");
            m.setAccessible(true);
            Object rt = m.invoke(null);
            log("hiddenapi","ACCESSIBLE","VMRuntime reachable via reflection (relaxed/greylisted)");
        } catch(Throwable t){ log("hiddenapi","BLOCKED", t.getClass().getSimpleName()); }
    }

    // helpers
    static String trim(String s){ return s.length()>120? s.substring(0,120):s; }
    static String join(List<String> l, int max){ StringBuilder sb=new StringBuilder(); for(int i=0;i<l.size()&&i<max;i++){ if(i>0)sb.append(","); sb.append(l.get(i)); } return sb.toString(); }
    static String dedup(List<String> l){ List<String> o=new ArrayList<String>(); for(int i=0;i<l.size();i++) if(!o.contains(l.get(i))) o.add(l.get(i)); return join(o,20); }
}
