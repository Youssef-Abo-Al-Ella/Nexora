#include <iostream>
#include <string>
#include <chrono>
#include <ADS.h>

int main()//it has some bugs, but get's the job done for testing purposes, will clean up later
{
	ADS ads;
	if (!ads.init("test_ads")) {
		std::cerr << "Failed to initialize ADS for logical name 'test_ads'\n";
		return 1;
	}

	std::string data = "Test line\n";
	std::cout << "do you want to clear the file before writing? (y/n): ";
	char choice;
	std::cin >> choice;
	std::cin.ignore(); // Clear newline from previous input
	if (choice == 'y' || choice == 'Y')
		ads.clear_file(); // Clear existing data for clean test

	std::cout << "what is the aes key? (leave empty for no encryption)(16-byte max): ";
	std::string key;
	std::cin >> key;
	if (key.length() > 16U) {
		std::cerr << "AES key must be 16 bytes or less.\n";
		return 1;
	}
	else if (key.size()) {
		ads.set_AES_key(key);
	}
	std::string exit = "exit", input;
	do {
		input = "";
		std::cout << "enter text to write (or 'exit' to quit): ";
		//std::cin.ignore(); // Clear newline from previous input
		std::getline(std::cin, input);
		auto t1 = std::chrono::high_resolution_clock::now();
		ads.write(input + "\n");
		auto t2 = std::chrono::high_resolution_clock::now();
		std::chrono::duration<double> elapsed = t2 - t1;
		std::cout << "Write time: " << elapsed.count() << " seconds\n";
		std::cout << "Reading back...\n";
		auto t3 = std::chrono::high_resolution_clock::now();
		std::string read_back = ads.read();
		auto t4 = std::chrono::high_resolution_clock::now();
		std::cout << "Read back: " << read_back;
		elapsed = t4 - t3;
		std::cout << "Read time: " << elapsed.count() << " seconds\n";
	} while (input != exit);

	return 0;
}
