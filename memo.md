java -Xmx128m -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar encrypt SunJCE input/plaintext-1GiB.txt output/encdata-sun-1g.bin

java -Xmx128m -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar encrypt BC input/plaintext-1GiB.txt output/encdata-bc-1g.bin

java -Xmx128m -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar decrypt SunJCE output/encdata-sun-1g.bin output/decdata-sun-1g.txt

java -Xmx128m -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar decrypt BC output/encdata-sun-1g.bin output/decdata-bc-1g.txt

java -Xmx128m -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar encrypt SunJCE input/plaintext-2GiB.txt output/encdata-sun-2g.bin // Error: SunJCE provider only supports input size up to 2147483647 bytes


java -Xmx128m -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar encrypt BC input/plaintext-2GiB.txt output/encdata-bc-2g.bin


java -Xmx4g -jar ./target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar encrypt BC output/encdata-bc-1g.bin　 output/decdata-sun-1g.txt