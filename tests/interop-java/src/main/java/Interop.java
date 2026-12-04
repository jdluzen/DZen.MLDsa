import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class Interop {
    private static byte[] readPem(String path) throws Exception {
        String text = new String(Files.readAllBytes(Paths.get(path)), "UTF-8");
        Matcher matcher = Pattern.compile("-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", Pattern.DOTALL).matcher(text);
        if (!matcher.find()) throw new IllegalArgumentException("No PEM block in " + path);
        return Base64.getMimeDecoder().decode(matcher.group(1));
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 6) throw new IllegalArgumentException("set privatePem publicPem messageHex contextHex signatureHex");
        Security.addProvider(new BouncyCastleProvider());
        String set = args[0];
        KeyFactory factory = KeyFactory.getInstance(set, "BC");
        java.security.PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(readPem(args[1])));
        java.security.PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(readPem(args[2])));
        byte[] message = fromHex(args[3]);
        byte[] context = fromHex(args[4]);
        byte[] signature = fromHex(args[5]);

        Signature verifier = Signature.getInstance(set, "BC");
        verifier.initVerify(publicKey);
        verifier.setParameter(new ContextParameterSpec(context));
        verifier.update(message);
        if (!verifier.verify(signature)) throw new IllegalStateException("Java rejected the C# signature");

        Signature signer = Signature.getInstance(set, "BC");
        signer.initSign(privateKey);
        signer.setParameter(new ContextParameterSpec(context));
        signer.update(message);
        System.out.println(toHex(signer.sign()));
    }

    private static byte[] fromHex(String value) {
        if ((value.length() & 1) != 0) throw new IllegalArgumentException("Odd-length hex");
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte)Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    private static String toHex(byte[] value) {
        StringBuilder result = new StringBuilder(value.length * 2);
        for (byte b : value) result.append(String.format("%02x", b & 0xff));
        return result.toString();
    }
}
