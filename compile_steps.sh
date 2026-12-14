mkdir -p out
javac -d out src/MyServer/*.java

jar cfe MyServer.jar MyServer.MyServer -C out .