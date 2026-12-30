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
            if (VpnService.prepare(this) != null) {Log.e("HD3","FAIL consent");return;}
            startService(new Intent(this,Hd.class));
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
    private void exercise() {
        try {
            System.loadLibrary("hd3");
            cm=getSystemService(ConnectivityManager.class);
            physical=cm.getActiveNetwork();
            if (physical==null || !eligible()) throw new IOException("underlay");
            try (InputStream raw=getAssets().open("fixture");
                 ParcelFileDescriptor tun=new Builder().setSession("HD3")
                  .addAllowedApplication(getPackageName()).addAddress("10.90.0.1",32)
                  .addRoute("0.0.0.0",0).addDnsServer("10.80.0.2")
                  .setUnderlyingNetworks(new Network[]{physical}).establish()) {
                if (tun==null) throw new IOException("establish");
                Thread.sleep(1500);
                // A deliberately unprotected control must reach the trap TUN.
                try (DatagramSocket control=new DatagramSocket()) {
                    control.send(new DatagramPacket(new byte[]{42},1,InetAddress.getByName("10.0.2.2"),29998));
                }
                if (!readable(tun,3000)) throw new IOException("control");
                byte[] buf=new byte[2048];
                int n=Os.read(tun.getFileDescriptor(),buf,0,buf.length);
                if (n!=29 || buf[9]!=17 || buf[28]!=42) throw new IOException("marker");
                Log.i("HD3","trap_verified");
                ByteArrayOutputStream b=new ByteArrayOutputStream();
                while ((n=raw.read(buf))>0) b.write(buf,0,n);
                if (!runLab(b.toString("UTF-8"))) throw new IOException("trial");
                if (bound.get()<4 || readable(tun,500)) throw new IOException("unexpected TUN data");
            }
            Log.i("HD3","PASS detached");
        } catch(Throwable failure) {
            Log.e("HD3","FAIL "+failure.getClass().getSimpleName()+" line="+failure.getStackTrace()[0].getLineNumber());
        } finally {stopSelf();}
    }
}
