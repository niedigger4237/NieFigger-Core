package org.nf;

import android.app.Activity;
import android.content.Intent;
import android.net.*;
import android.os.*;
import android.system.*;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.*;

public final class Hd extends VpnService {
    public static final class Start extends Activity {
        public void onCreate(Bundle state) {
            super.onCreate(state);
            Intent consent=VpnService.prepare(this);
            if (consent==null) startService(new Intent(this,Hd.class));
            else {
                Log.i("HD3","AVD_consent");
                startActivityForResult(consent, 1);
            }
        }
        @Override protected void onActivityResult(int code, int result, Intent data) {
            super.onActivityResult(code, result, data);
            if (code==1 && result==RESULT_OK && VpnService.prepare(this)==null)
                startService(new Intent(this,Hd.class));
            else Log.e("HD3","FAIL consent");
        }
    }
    private native boolean runLab(String data);
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicInteger bound = new AtomicInteger();
    private ConnectivityManager cm;
    private Network physical;

    private boolean eligible() {
        NetworkCapabilities caps=cm.getNetworkCapabilities(physical);
        return caps!=null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }
    public long bind(int fd, long expected) throws IOException {
        long token=physical.getNetworkHandle();
        if (!eligible() || (expected!=0 && expected!=token)) return 0;
        try (ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)) {
            physical.bindSocket(copy.getFileDescriptor());
        }
        if (!protect(fd) || !eligible()) return 0;
        Log.i("HD3","protected=" + bound.incrementAndGet());
        return token;
    }
    public int onStartCommand(Intent i, int flags, int startId) {
        if (started.compareAndSet(false,true)) new Thread(this::exercise).start();
        return START_NOT_STICKY;
    }
    private static boolean readable(ParcelFileDescriptor fd, int ms) throws Exception {
        StructPollfd poll=new StructPollfd();
        poll.fd=fd.getFileDescriptor();
        poll.events=(short)OsConstants.POLLIN;
        return Os.poll(new StructPollfd[]{poll},ms)>0;
    }
    // Android may validate a new VPN (e.g. DNS connectivity probes) before
    // the marker arrives. Never allow a fixture packet to hit this interface.
    private static void trap(ParcelFileDescriptor tun, boolean expectMarker) throws Exception {
        byte[] b=new byte[65535];
        long end=SystemClock.elapsedRealtime()+(expectMarker?4000:800);
        int background=0;
        while (SystemClock.elapsedRealtime()<end && readable(tun,expectMarker?3000:500)) {
            int n=Os.read(tun.getFileDescriptor(),b,0,b.length);
            // A new TUN can receive IPv6 router/neighbor discovery even
            // without IPv6 application routes. Only allow multicast ICMPv6.
            if (n>=48 && b[0]>>4==6 && b[24]==(byte)255) {
                // MLDv2 uses an IPv6 Hop-by-Hop header (Router Alert).
                boolean mld=n>=56 && b[6]==0 && b[40]==58 && b[41]==0 && b[42]==5 &&
                    b[43]==2 && b[44]==0 && b[45]==0 && (b[48]&255)==143;
                boolean nd=b[6]==58 && (b[40]&255)>=130 && (b[40]&255)<=136;
                if ((mld || nd) && ++background<=128) continue;
            }
            if (n<20 || (b[0]>>4)!=4) {
                Log.e("HD3","unexpected_frame n="+n+" version="+(b[0]>>4)+" proto="+b[6]);
                throw new IOException("frame");
            }
            boolean gateway=b[16]==10 && b[17]==0 && b[18]==2 && b[19]==2;
            if (expectMarker && gateway && n==29 && b[9]==17 &&
                (((b[22]&255)<<8)|(b[23]&255))==29998 && b[28]==42) {
                Log.i("HD3","trap_verified background="+background);
                return;
            }
            if (gateway || b[16]==10 || (b[16]&255)==192 || n>=1000 || ++background>128) {
                Log.e("HD3","unexpected_ipv4 n="+n+" proto="+b[9]+" gateway="+gateway);
                throw new IOException("fixture entered TUN");
            }
        }
        if (expectMarker) throw new IOException("control");
        Log.i("HD3","trap_clean background="+background);
    }
    private void exercise() {
        try {
            System.loadLibrary("hd3");
            cm=getSystemService(ConnectivityManager.class);
            physical=cm.getActiveNetwork();
            if (physical==null || !eligible()) throw new IOException("underlay");
            try (InputStream raw=getAssets().open("fixture");
                 ParcelFileDescriptor tun=new Builder().setSession("HD3")
                  .addAllowedApplication(getPackageName()).addAddress("10.90.0.1",32)
                  .addRoute("0.0.0.0",0).addDnsServer("203.0.113.53")
                  .setUnderlyingNetworks(new Network[]{physical}).establish()) {
                if (tun==null) throw new IOException("establish");
                Thread.sleep(1500);
                // A deliberately unprotected control must reach the trap TUN.
                try (DatagramSocket control=new DatagramSocket()) {
                    control.send(new DatagramPacket(new byte[]{42},1,InetAddress.getByName("10.0.2.2"),29998));
                }
                trap(tun,true);
                byte[] buf=new byte[2048];
                int n;
                ByteArrayOutputStream b=new ByteArrayOutputStream();
                while ((n=raw.read(buf))>0) b.write(buf,0,n);
                if (!runLab(b.toString("UTF-8"))) throw new IOException("trial");
                trap(tun,false);
                if (bound.get()<4) throw new IOException("unexpected TUN data");
            }
            Log.i("HD3","PASS detached");
        } catch(Throwable failure) {
            Log.e("HD3","FAIL "+failure.getClass().getSimpleName()+" line="+failure.getStackTrace()[0].getLineNumber());
        } finally {stopSelf();}
    }
}
