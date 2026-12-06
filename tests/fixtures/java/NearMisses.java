class NearMisses {
    // Cipher.getInstance("RSA/ECB/PKCS1Padding") in a comment
    private String algorithm = "RSA";
    private String design = "certain tokenizer settings";
    String transformation() { return "AES/GCM/NoPadding"; }
    /* KeyAgreement.getInstance("ECDH") */
    String block = """
        Cipher.getInstance("DES") inside a text block is a string, but it is not a call
        """;
}
